"""
Computer Vision Interface-Element Detection Subsystem.
Detects interface elements: brand wordmarks, password inputs, action buttons, and alert banners.
Implements FR-CV-01 to FR-CV-05 and AC-CV-01 to AC-CV-03.

How it works (no neural detector is bundled):
  1. Classical OpenCV contour analysis finds rectangular UI shapes in the pixels:
     outlined boxes with a plain interior (text inputs) and solid filled boxes (buttons / banners).
  2. Those shapes are grounded with the OCR text located inside or next to them.
     A "Password" label next to an input box becomes a `password_field`; "Verify" inside a filled
     box becomes a `payment_button`; and so on.
  3. Text-only matches (no supporting shape) are still reported, at lower confidence.

Brand "logos" are recognised from the brand's *written name* (wordmark) on screen. Purely
pictorial logos without text are not recognised.
"""

import re
from typing import List, Dict, Any, Optional
import cv2
import numpy as np
from backend.config import settings
from backend.services.brand_aliases import EXTRA_BRAND_ALIASES, match_brand_token

# Kept for backward compatibility with earlier imports
EXPANDED_BRAND_KEYWORDS = EXTRA_BRAND_ALIASES

_BRAND_NAMES = list(EXTRA_BRAND_ALIASES.keys())

_PASSWORD_RE = re.compile(
    r"(?<![a-z])(?:password|passcode|passphrase|pin|otp|cvv|cvc|seed\s*phrase|secret\s*key|recovery\s*phrase)(?![a-z])"
    r"|รหัสผ่าน|รหัส\s*pin|รหัส\s*otp|contraseña|mot\s+de\s+passe|passwort|密码|パスワード",
    re.IGNORECASE
)
_ACTION_RE = re.compile(
    r"(?<![a-z])(?:verify|update|confirm|pay|login|log\s*in|sign\s*in|claim|unlock|cancel|dispute|refund|track|"
    r"reschedule|appeal|continue|submit|restore)(?![a-z])"
    r"|ยืนยัน|เข้าสู่ระบบ|ชำระเงิน|ตรวจสอบ|ดำเนินการ|คลิก",
    re.IGNORECASE
)
_WARNING_RE = re.compile(
    r"(?<![a-z])(?:suspended|locked|warning|breach|compromised|urgent|restricted|declined|attention|alert|"
    r"unauthori[sz]ed|expired)(?![a-z])"
    r"|ระงับ|แจ้งเตือน|ด่วน|ถูกล็อค|อายัด",
    re.IGNORECASE
)

# Confidence levels
_CONF_VISUALLY_GROUNDED = 0.90   # text + matching UI shape found in the pixels
_CONF_TEXT_ONLY = 0.60           # text cue only, no supporting UI shape


def find_ui_rectangles(np_image: np.ndarray) -> List[Dict[str, Any]]:
    """
    Finds rectangular UI shapes using edge + contour analysis.
    Returns normalized boxes tagged as 'input' (outlined, plain interior) or 'filled' (solid colour).
    """
    try:
        height, width = np_image.shape[:2]
        if height < 40 or width < 40:
            return []
        gray = cv2.cvtColor(np_image, cv2.COLOR_RGB2GRAY) if np_image.ndim == 3 else np_image
        edges = cv2.Canny(gray, 40, 120)
        edges = cv2.dilate(edges, np.ones((2, 2), np.uint8), iterations=1)
        contours, _ = cv2.findContours(edges, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)

        page_bg = float(np.median(gray))
        rects: List[Dict[str, Any]] = []
        for cnt in contours:
            x, y, w, h = cv2.boundingRect(cnt)
            # UI controls: reasonably wide, short, clearly wider than tall
            if w < width * 0.12 or w > width * 0.97 or h < max(14, height * 0.018) or h > height * 0.14:
                continue
            if w / float(h) < 2.0:
                continue
            # The contour must actually be box-shaped, not a line of text
            if cv2.contourArea(cnt) < 0.55 * w * h:
                continue

            inset_x, inset_y = max(2, w // 12), max(2, h // 5)
            interior = gray[y + inset_y:y + h - inset_y, x + inset_x:x + w - inset_x]
            if interior.size == 0:
                continue
            interior_median = float(np.median(interior))
            uniform_ratio = float(np.mean(np.abs(interior.astype(np.int16) - interior_median) < 18))

            if abs(interior_median - page_bg) >= 35 and uniform_ratio >= 0.55:
                kind = "filled"      # solid coloured block: button or banner
            elif uniform_ratio >= 0.80:
                kind = "input"       # outlined box with an (almost) empty interior
            else:
                continue

            rects.append({
                "kind": kind,
                "box": {
                    "xmin": round(x / width, 4), "ymin": round(y / height, 4),
                    "xmax": round((x + w) / width, 4), "ymax": round((y + h) / height, 4)
                }
            })

        # De-duplicate nested / repeated contours of the same control
        rects.sort(key=lambda r: (r["box"]["xmax"] - r["box"]["xmin"]) * (r["box"]["ymax"] - r["box"]["ymin"]), reverse=True)
        unique: List[Dict[str, Any]] = []
        for r in rects:
            if not any(_iou(r["box"], u["box"]) > 0.6 for u in unique):
                unique.append(r)
        return unique[:60]
    except Exception:
        return []


def _iou(a: Dict[str, float], b: Dict[str, float]) -> float:
    ix = max(0.0, min(a["xmax"], b["xmax"]) - max(a["xmin"], b["xmin"]))
    iy = max(0.0, min(a["ymax"], b["ymax"]) - max(a["ymin"], b["ymin"]))
    inter = ix * iy
    union = (a["xmax"] - a["xmin"]) * (a["ymax"] - a["ymin"]) + (b["xmax"] - b["xmin"]) * (b["ymax"] - b["ymin"]) - inter
    return inter / union if union > 0 else 0.0


def _center_inside(inner: Dict[str, float], outer: Dict[str, float], tol: float = 0.01) -> bool:
    cx = (inner["xmin"] + inner["xmax"]) / 2.0
    cy = (inner["ymin"] + inner["ymax"]) / 2.0
    return outer["xmin"] - tol <= cx <= outer["xmax"] + tol and outer["ymin"] - tol <= cy <= outer["ymax"] + tol


def _associated_input(label_box: Dict[str, float], rects: List[Dict[str, Any]]) -> Optional[Dict[str, float]]:
    """Finds the input box a label belongs to: the label is inside it (placeholder) or just above/left of it."""
    best, best_gap = None, 1.0
    for r in rects:
        if r["kind"] != "input":
            continue
        rb = r["box"]
        if _center_inside(label_box, rb):
            return rb
        horizontally_aligned = rb["xmin"] - 0.05 <= label_box["xmin"] <= rb["xmax"]
        gap_below = rb["ymin"] - label_box["ymax"]
        if horizontally_aligned and -0.005 <= gap_below <= 0.07 and gap_below < best_gap:
            best, best_gap = rb, gap_below
    return best


def detect_visual_elements(
    np_image: np.ndarray,
    ocr_tokens: List[Dict[str, Any]],
    qr_detections: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """
    Multimodal visual element detector combining contour analysis and spatial OCR grounding.
    Extracts brand wordmarks, password fields, action buttons, and warning banners.
    """
    detected_objects: List[Dict[str, Any]] = []
    ui_rects = find_ui_rectangles(np_image)

    # 1. Add detected QR codes as CV objects
    for qr in qr_detections:
        detected_objects.append({
            "object_class": "qr_code",
            "confidence": 0.98,
            "box": qr["box"],
            "matched_brand": None,
            "visually_grounded": True
        })

    seen_brand_boxes = set()
    for token in ocr_tokens:
        text = str(token.get("text", ""))
        box = token.get("box")
        if not text or not isinstance(box, dict):
            continue

        # 2. Brand wordmarks (higher confidence in the header area, where logos live)
        brand_name = match_brand_token(text, _BRAND_NAMES)
        if brand_name:
            key = (brand_name, round(box["ymin"], 2))
            if key not in seen_brand_boxes:
                seen_brand_boxes.add(key)
                detected_objects.append({
                    "object_class": "brand_logo",
                    "confidence": 0.92 if box["ymin"] < 0.35 else 0.78,
                    "box": box,
                    "matched_brand": brand_name,
                    "visually_grounded": False
                })

        # 3. Password / credential inputs: label must sit in or beside an input box to be "grounded"
        if _PASSWORD_RE.search(text):
            input_box = _associated_input(box, ui_rects)
            detected_objects.append({
                "object_class": "password_field",
                "confidence": _CONF_VISUALLY_GROUNDED if input_box else _CONF_TEXT_ONLY,
                "box": input_box or box,
                "matched_brand": None,
                "visually_grounded": input_box is not None
            })

        # 4. Action buttons: action verb inside a solid filled rectangle
        if _ACTION_RE.search(text):
            button = next((r["box"] for r in ui_rects if r["kind"] == "filled" and _center_inside(box, r["box"])), None)
            detected_objects.append({
                "object_class": "payment_button",
                "confidence": _CONF_VISUALLY_GROUNDED if button else _CONF_TEXT_ONLY,
                "box": button or box,
                "matched_brand": None,
                "visually_grounded": button is not None
            })

        # 5. Warning banners: alarm wording, stronger when rendered on a coloured band
        if _WARNING_RE.search(text):
            banner = next((r["box"] for r in ui_rects if r["kind"] == "filled" and _center_inside(box, r["box"])), None)
            detected_objects.append({
                "object_class": "warning_banner",
                "confidence": 0.88 if banner else _CONF_TEXT_ONLY,
                "box": banner or box,
                "matched_brand": None,
                "visually_grounded": banner is not None
            })

    # Collapse duplicates that resolved to the same control (several words inside one button)
    unique: List[Dict[str, Any]] = []
    for obj in detected_objects:
        duplicate = next(
            (u for u in unique
             if u["object_class"] == obj["object_class"] and u.get("matched_brand") == obj.get("matched_brand")
             and _iou(u["box"], obj["box"]) > 0.85),
            None
        )
        if duplicate is None:
            unique.append(obj)
        elif obj["confidence"] > duplicate["confidence"]:
            duplicate.update(obj)

    # Filter by confidence threshold (FR-CV-04)
    return [obj for obj in unique if obj["confidence"] >= settings.CV_CONFIDENCE_THRESHOLD]
