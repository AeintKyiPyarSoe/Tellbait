"""
Multilingual Optical Character Recognition (OCR) Engine.
Supports English, Thai (ไทย), Spanish, French, German, Chinese, Japanese, and other languages.
Features ONNX-accelerated recognition, PyThaiNLP word segmentation, multi-pass robustness, and PII scrubbing.
Implements FR-OCR-01 through FR-OCR-05 and AC-OCR-01 to AC-OCR-03.
"""

import sys
import re
import time
import logging
import threading
import concurrent.futures
from pathlib import Path
from typing import Dict, Any, List, Optional
from PIL import Image, ImageEnhance
import numpy as np

logger = logging.getLogger("tellbait.ocr")

# RapidOCR ONNX-based multilingual engine (imported first to initialize ONNX Runtime DLLs cleanly)
try:
    import onnxruntime  # noqa: F401
    from rapidocr_onnxruntime import RapidOCR
    HAS_RAPIDOCR = True
except Exception:
    HAS_RAPIDOCR = False


def _patch_rapidocr_keys_path() -> None:
    """
    rapidocr-onnxruntime 1.2.x drops the custom dictionary path ('rec_keys_path') that the Thai model
    needs, so its parameter parser is replaced. Newer releases (1.3+) forward it themselves and have
    no such method; they are left untouched.
    """
    try:
        import rapidocr_onnxruntime.utils as r_utils
        updater = r_utils.UpdateParameters
    except Exception:
        return
    if not hasattr(updater, "update_rec_params"):
        return

    def _update_rec_params(self, config, rec_dict):
        if rec_dict:
            renamed = {
                (k.replace("rec_", "", 1) if k.startswith(("rec_model_path", "rec_keys_path")) else k): v
                for k, v in rec_dict.items()
            }
            if "model_path" not in renamed:
                renamed["model_path"] = str(r_utils.root_dir / config["model_path"])
            config.update(renamed)
        return config

    updater.update_rec_params = _update_rec_params


if HAS_RAPIDOCR:
    _patch_rapidocr_keys_path()

# Optional native winocr
try:
    import winocr
    import winrt.windows.media.ocr as winrt_ocr
    HAS_WINOCR = True
except Exception:
    HAS_WINOCR = False

# PyThaiNLP for Thai word segmentation
try:
    from pythainlp.tokenize import word_tokenize as thai_word_tokenize
    HAS_PYTHAINLP = True
except Exception:
    HAS_PYTHAINLP = False

def _segment_words(line_str: str) -> List[str]:
    """Splits a recognised line into words; Thai has no spaces, so PyThaiNLP is used when available."""
    if HAS_PYTHAINLP and re.search(r"[\u0e00-\u0e7f]", line_str):
        try:
            words = [w.strip() for w in thai_word_tokenize(line_str, engine="newmm") if w.strip()]
            if words:
                return words
        except Exception:
            # A tokenizer problem must never discard text the OCR engine already read correctly
            logger.exception("Thai word segmentation failed; falling back to whitespace split")
    return [w.strip() for w in line_str.split() if w.strip()]


# Global singletons for OCR engines. RapidOCR objects keep per-call state, so creating and running
# them is serialised: simultaneous scans queue here instead of corrupting each other or exhausting
# memory (each inference already uses every CPU core).
_THAI_RAPID_ENGINE = None
_DEFAULT_RAPID_ENGINE = None
_ENGINE_LOCK = threading.RLock()

# Lines recognised with less confidence than this are treated as unread
MIN_LINE_CONFIDENCE = 0.5
# 'use_angle_cls' is the 1.2.x name of the text-rotation option, 'use_cls' the 1.3+ name.
# text_score=0 returns every line, so that unread ones can be noticed instead of silently dropped.
_ENGINE_OPTIONS = {"use_angle_cls": False, "use_cls": False, "text_score": 0.0}

def get_thai_rapid_engine() -> Optional[Any]:
    """Initializes or returns cached multilingual Thai+Latin RapidOCR engine."""
    global _THAI_RAPID_ENGINE
    if _THAI_RAPID_ENGINE is not None:
        return _THAI_RAPID_ENGINE

    if not HAS_RAPIDOCR:
        return None

    if getattr(sys, "frozen", False):
        meipass = Path(sys._MEIPASS)
        thai_model_path = meipass / "backend" / "models" / "ocr" / "thai" / "rec.onnx"
        if not thai_model_path.exists():
            thai_model_path = meipass / "models" / "ocr" / "thai" / "rec.onnx"
        thai_dict_path = meipass / "backend" / "models" / "ocr" / "thai" / "dict.txt"
        if not thai_dict_path.exists():
            thai_dict_path = meipass / "models" / "ocr" / "thai" / "dict.txt"
    else:
        base_dir = Path(__file__).resolve().parent.parent
        thai_model_path = base_dir / "models" / "ocr" / "thai" / "rec.onnx"
        thai_dict_path = base_dir / "models" / "ocr" / "thai" / "dict.txt"

    if thai_model_path.exists() and thai_dict_path.exists():
        try:
            _THAI_RAPID_ENGINE = RapidOCR(
                rec_model_path=str(thai_model_path),
                rec_keys_path=str(thai_dict_path),
                **_ENGINE_OPTIONS
            )
            return _THAI_RAPID_ENGINE
        except Exception:
            logger.exception("Could not load the Thai OCR model from %s", thai_model_path)
    else:
        logger.error("Thai OCR model files not found (looked for %s and %s)", thai_model_path, thai_dict_path)

    return None

def get_default_rapid_engine() -> Optional[Any]:
    """Initializes or returns cached default CJK+Latin RapidOCR engine."""
    global _DEFAULT_RAPID_ENGINE
    if _DEFAULT_RAPID_ENGINE is not None:
        return _DEFAULT_RAPID_ENGINE

    if not HAS_RAPIDOCR:
        return None

    try:
        _DEFAULT_RAPID_ENGINE = RapidOCR(**_ENGINE_OPTIONS)
        return _DEFAULT_RAPID_ENGINE
    except Exception:
        logger.exception("Could not load the default OCR model")
        return None

def warm_up() -> None:
    """Loads the OCR model in the background at start-up so the first scan is not slowed down."""
    try:
        with _ENGINE_LOCK:
            engine = get_thai_rapid_engine()
        _run_engine(engine, np.full((64, 320, 3), 255, dtype=np.uint8), 320, 64)
    except Exception:
        logger.exception("OCR warm-up failed; the model will be loaded by the first scan")


def is_luhn_valid(card_number: str) -> bool:
    """Verifies Luhn checksum for 13-19 digit credit card numbers."""
    digits = [int(d) for d in re.sub(r"\D", "", card_number)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0

def is_thai_national_id(number: str) -> bool:
    """Verifies the mod-11 checksum of a 13-digit Thai national ID number."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) != 13 or digits[0] == 0:
        return False
    total = sum(d * (13 - i) for i, d in enumerate(digits[:12]))
    return (11 - total % 11) % 10 == digits[12]

_CARD_PATTERN = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_THAI_ID_PATTERN = re.compile(r"(?<![\d-])\d[ -]?\d{4}[ -]?\d{5}[ -]?\d{2}[ -]?\d(?![\d-])")
# Codes are often shown in two halves so that they are easier to read: '123-456', '482 913'
_SPLIT_CODE = r"\d{3,4}[ -]\d{3,4}"
_SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:password|passwd|passcode|pin|secret|otp|cvv|cvc|verification\s+code|security\s+code"
    r"|contraseña|mot\s+de\s+passe|passwort)|รหัสผ่าน|รหัส\s*otp|รหัสยืนยัน|密码|パスワード)"
    r"(\s*(?:is|คือ)?\s*[:=：]\s*|\s+is\s+|\s*คือ\s*|\s+)(" + _SPLIT_CODE + r"(?!\w)|[^\s]+)"
)
# Secrets carried in a link: only the value is hidden, the rest of the address stays readable
_URL_SECRET_PATTERN = re.compile(
    r"(?i)([?&;#](?:otp|pin|pass|passwd|password|passcode|pwd|code|token|secret|cvv|cvc|auth|session|sessionid|sid|key|apikey|api_key|access_token)=)"
    r"([^&;#\s\"'<>]+)"
)
# "482913 is your verification code" / "Your code is 482913" / "รหัส OTP ของคุณคือ 482913"
_CODE_BEFORE_LABEL_PATTERN = re.compile(
    r"(?i)(?<![\w-])(?:" + _SPLIT_CODE + r"|(?:[a-z]{1,2}-)?\d{4,8})(?=\s+is\s+(?:your|the|my)\b[^.\n]{0,40}?\b(?:otp|code|pin|passcode|password)\b)"
)
_CODE_AFTER_LABEL_PATTERN = re.compile(
    r"(?i)((?:\b(?:otp|code|pin|passcode)(?:\s+is\s*:?|\s*[:=])\s*)|(?:รหัส|otp)[^\d\n]{0,30}(?:คือ|:)\s*)(" + _SPLIT_CODE + r"|(?:[a-z]{1,2}-)?\d{4,8})(?!\w)"
)
MASK = "********"

def _is_link(value: str) -> bool:
    """True when the whole value is a link, as in 'Confirm your password: https://example.com/login'."""
    from backend.services.url_analyzer import extract_urls, refang
    if "." not in value:
        return False
    value = refang(value)
    links = extract_urls(value)
    if len(links) != 1 or not value.startswith(links[0]):
        return False
    return not re.search(r"[A-Za-z0-9]", value[len(links[0]):])

def mask_pii(text: str) -> str:
    """
    Masks sensitive values before anything is stored or returned (FR-OCR-04 / AC-OCR-02):
      * payment card numbers (13-19 digits, Luhn-valid) -> ****-****-****-1234
      * Thai national ID numbers (13 digits, checksum-valid)
      * values that follow password / PIN / OTP / CVV labels, one-time codes written before their
        label ("482913 is your code"), and secrets inside a link ("?otp=482913")
    """
    def cc_replacer(match):
        raw = match.group(0)
        digits_only = re.sub(r"\D", "", raw)
        if 13 <= len(digits_only) <= 19 and is_luhn_valid(digits_only):
            return "****-****-****-" + digits_only[-4:]
        return raw

    def thai_id_replacer(match):
        raw = match.group(0)
        if is_thai_national_id(raw):
            return "*-****-*****-**-" + re.sub(r"\D", "", raw)[-1]
        return raw

    def secret_replacer(match):
        value = match.group(3)
        separator = match.group(2).strip()
        # A link after the label is where the reader should type the password, not the password itself.
        # Hiding it would keep it from being checked. Secrets inside the link are already masked above.
        if value.startswith(MASK) or _is_link(value):
            return match.group(0)
        # Only mask things that look like a secret value, not the next ordinary word
        looks_secret = (
            bool(re.search(r"\d", value)) or separator.endswith((":", "=", "：")) or
            (len(value) >= 8 and value.lower() != value and value.upper() != value)
        )
        return f"{match.group(1)}: {MASK}" if looks_secret else match.group(0)

    sanitized = _THAI_ID_PATTERN.sub(thai_id_replacer, text)
    sanitized = _CARD_PATTERN.sub(cc_replacer, sanitized)
    sanitized = _URL_SECRET_PATTERN.sub(lambda m: m.group(1) + MASK, sanitized)
    sanitized = _CODE_BEFORE_LABEL_PATTERN.sub(MASK, sanitized)
    sanitized = _CODE_AFTER_LABEL_PATTERN.sub(lambda m: m.group(1) + MASK, sanitized)
    sanitized = _SECRET_PATTERN.sub(secret_replacer, sanitized)
    return sanitized

def mask_tokens(tokens: List[Dict[str, Any]], sanitized_text: str) -> List[Dict[str, Any]]:
    """Returns a copy of OCR tokens in which any token removed by PII masking is blanked out."""
    safe = []
    for t in tokens:
        text = str(t.get("text", ""))
        hidden = bool(text) and text not in sanitized_text and bool(re.search(r"\d|[A-Za-z]", text))
        safe.append({**t, "text": "****" if hidden else text})
    return safe

def detect_languages(text: str) -> List[str]:
    """Detects languages present in the text (single source of truth lives in nlp_analyzer)."""
    from backend.services.nlp_analyzer import detect_languages as _detect
    langs = _detect(text)
    return langs if langs else ["en"]

def _run_winocr_pass(img: Image.Image, lang: str = "en") -> Optional[Dict[str, Any]]:
    """Executes single WinOCR pass in isolated thread."""
    if not HAS_WINOCR:
        return None
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(winocr.recognize_pil_sync, img, lang).result()
    except Exception:
        return None

def _clamp01(value: float) -> float:
    return round(max(0.0, min(1.0, float(value))), 4)


def _run_engine(engine: Any, np_img: np.ndarray, width: int, height: int) -> List[Dict[str, Any]]:
    """Runs one RapidOCR engine and returns every detected line with a normalized box."""
    if engine is None:
        return []
    with _ENGINE_LOCK:
        result, _ = engine(np_img)
    lines = []
    for box_pts, text_val, conf_val in result or []:
        text = str(text_val).strip()
        xs = [p[0] for p in box_pts]
        ys = [p[1] for p in box_pts]
        lines.append({
            "text": text,
            "confidence": round(float(conf_val), 3) if text else 0.0,
            "box": {
                "xmin": _clamp01(min(xs) / width), "ymin": _clamp01(min(ys) / height),
                "xmax": _clamp01(max(xs) / width), "ymax": _clamp01(max(ys) / height)
            }
        })
    return lines


def _is_read(line: Dict[str, Any]) -> bool:
    return bool(line["text"]) and line["confidence"] >= MIN_LINE_CONFIDENCE


def _same_place(a: Dict[str, float], b: Dict[str, float]) -> bool:
    """True when two line boxes cover mostly the same area of the picture."""
    w = min(a["xmax"], b["xmax"]) - max(a["xmin"], b["xmin"])
    h = min(a["ymax"], b["ymax"]) - max(a["ymin"], b["ymin"])
    if w <= 0 or h <= 0:
        return False
    smaller = min((a["xmax"] - a["xmin"]) * (a["ymax"] - a["ymin"]), (b["xmax"] - b["xmin"]) * (b["ymax"] - b["ymin"]))
    return smaller > 0 and (w * h) / smaller >= 0.5


_CJK_PATTERN = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")


def _merge_lines(primary: List[Dict[str, Any]], secondary: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Adds the lines the Chinese/Japanese model could read to those the Thai+Latin model read.
    A line replaces its counterpart when that one was unread, or when it contains CJK characters
    (which the Thai+Latin model can only render as Latin gibberish) and is the more confident reading.
    """
    merged = [l for l in primary]
    for cand in secondary:
        if not _is_read(cand):
            continue
        overlapping = [l for l in merged if _same_place(l["box"], cand["box"])]
        is_cjk = bool(_CJK_PATTERN.search(cand["text"]))
        if all(not _is_read(l) or (is_cjk and cand["confidence"] > l["confidence"]) for l in overlapping):
            merged = [l for l in merged if not any(l is o for o in overlapping)]
            merged.append(cand)
    merged.sort(key=lambda l: (round(l["box"]["ymin"], 2), l["box"]["xmin"]))
    return merged


def _tokens_for(line: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Splits a line into words and spreads them evenly across the line's box."""
    words = _segment_words(line["text"])
    box = line["box"]
    span = (box["xmax"] - box["xmin"]) / max(1, len(words))
    return [{
        "text": word,
        "confidence": line["confidence"],
        "box": {
            "xmin": round(box["xmin"] + i * span, 4), "ymin": box["ymin"],
            "xmax": round(box["xmin"] + (i + 1) * span, 4), "ymax": box["ymax"]
        }
    } for i, word in enumerate(words)]


def _winocr_lines(pil_image: Image.Image, width: int, height: int) -> List[Dict[str, Any]]:
    raw_ocr = _run_winocr_pass(pil_image, "en")
    lines = []
    for line in (raw_ocr or {}).get("lines", []):
        text = line.get("text", "").strip()
        rects = [w.get("bounding_rect") for w in line.get("words", []) if w.get("bounding_rect")]
        if not text:
            continue
        box = {"xmin": 0.0, "ymin": 0.0, "xmax": 1.0, "ymax": 1.0}
        if rects:
            box = {
                "xmin": _clamp01(min(float(r["x"]) for r in rects) / width),
                "ymin": _clamp01(min(float(r["y"]) for r in rects) / height),
                "xmax": _clamp01(max(float(r["x"]) + float(r["width"]) for r in rects) / width),
                "ymax": _clamp01(max(float(r["y"]) + float(r["height"]) for r in rects) / height)
            }
        lines.append({"text": text, "box": box, "confidence": 0.95})
    return lines


def extract_text_from_image(pil_image: Image.Image) -> Dict[str, Any]:
    """
    Multilingual multi-pass OCR extraction for real-world screenshots.
    Supports English, Thai, Spanish, French, German and Chinese; Japanese is read partially
    (kanji and Latin text). Returns normalized token coordinates and line spans in [0.0, 1.0].
    """
    start_time = time.time()
    width, height = pil_image.size
    np_img = np.array(pil_image.convert("RGB"))
    found: List[Dict[str, Any]] = []

    def word_count(lines: List[Dict[str, Any]]) -> int:
        return sum(len(l["text"].split()) for l in lines if _is_read(l))

    # 1. Primary pass: Thai & Latin model
    with _ENGINE_LOCK:
        thai_engine = get_thai_rapid_engine()
    try:
        found = _run_engine(thai_engine, np_img, width, height)
    except Exception:
        logger.exception("Primary (Thai+Latin) OCR pass failed")

    # 2. Second pass with the CJK+Latin model when little was read, or when a notable share of the
    #    text-shaped lines could not be read (typically Chinese or Japanese next to a Latin link)
    wide = [l for l in found if (l["box"]["xmax"] - l["box"]["xmin"]) * width > 3 * (l["box"]["ymax"] - l["box"]["ymin"]) * height]
    unread_wide = [l for l in wide if not _is_read(l)]
    if word_count(found) < 4 or (unread_wide and len(unread_wide) >= 0.2 * len(wide)):
        try:
            with _ENGINE_LOCK:
                default_engine = get_default_rapid_engine()
            found = _merge_lines(found, _run_engine(default_engine, np_img, width, height))
        except Exception:
            logger.exception("Secondary (CJK) OCR pass failed")

    # 3. WinOCR fallback if still empty
    if not any(_is_read(l) for l in found) and HAS_WINOCR:
        found = _winocr_lines(pil_image, width, height) or found

    # 4. Contrast enhancement if extraction remains very sparse
    if word_count(found) < 4:
        try:
            enhanced = ImageEnhance.Sharpness(ImageEnhance.Contrast(pil_image).enhance(2.0)).enhance(1.8)
            engine = thai_engine or get_default_rapid_engine()
            retry = _run_engine(engine, np.array(enhanced.convert("RGB")), width, height)
            if word_count(retry) > word_count(found):
                found = retry
        except Exception:
            logger.exception("Contrast-enhanced OCR pass failed")

    lines = [l for l in found if _is_read(l)]
    unread_count = len(found) - len(lines)
    tokens = [t for l in lines for t in _tokens_for(l)]

    full_text = "\n".join(l["text"] for l in lines)
    sanitized_text = mask_pii(full_text)
    avg_conf = sum(t["confidence"] for t in tokens) / len(tokens) if tokens else 0.0

    return {
        "raw_text": full_text,
        "sanitized_text": sanitized_text,
        "word_count": len(tokens),
        "avg_confidence": round(avg_conf, 2),
        "tokens": tokens,
        "lines": lines,
        "unread_line_count": unread_count,
        "detected_languages": detect_languages(full_text),
        "latency_ms": round((time.time() - start_time) * 1000.0, 2)
    }
