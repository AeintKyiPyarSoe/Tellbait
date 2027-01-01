"""
Regression tests for the problems fixed in v1.3.0 and later 1.3 releases. Nearly all of them fail on the
version before the fix; the others guard behaviour next to a fix.
"""

import http.server
import io
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pytest
import qrcode
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

import run as launcher
from backend import config
from backend.database.connection import SessionLocal, init_db
from backend.database.models import BrandDomainModel, BrandModel
from backend.database.seed import COMPREHENSIVE_BRANDS
from backend.main import app
from backend.routers.samples import SAMPLE_METADATA
from backend.services import ocr_engine, qr_decoder
from backend.services.image_preprocessor import process_and_save_image
from backend.services.nlp_analyzer import analyze_text_semantics, split_sentences
from backend.services.ocr_engine import mask_pii
from backend.services.url_analyzer import extract_urls, find_lookalike_brand, locate_urls
from backend.services.xai_generator import generate_visual_overlay
from samples.generate_samples import generate_all_samples

init_db()
client = TestClient(app)
ROOT = Path(__file__).resolve().parent.parent


def _png(image: Image.Image) -> bytes:
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


def _qr(payload: str) -> Image.Image:
    code = qrcode.QRCode(box_size=6, border=4)
    code.add_data(payload)
    code.make()
    return code.make_image().convert("RGB")


def _on_canvas(*pictures: Image.Image) -> Image.Image:
    canvas = Image.new("RGB", (60 + 420 * len(pictures), 460), "white")
    for i, picture in enumerate(pictures):
        canvas.paste(picture, (40 + 420 * i, 40))
    return canvas


def _scan(image: Image.Image) -> dict:
    resp = client.post("/api/v1/scan", files={"file": ("shot.png", _png(image), "image/png")})
    assert resp.status_code == 201, resp.text
    return resp.json()


def _scan_text(text: str) -> dict:
    resp = client.post("/api/v1/scan/text", json={"text": text})
    assert resp.status_code == 201, resp.text
    return resp.json()


def _codes(data: dict) -> dict:
    return {i["indicator_code"]: i for i in data["risk_assessment"]["indicators"]}


# --- Privacy ------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, secret", [
    ("482913 is your verification code", "482913"),
    ("G-482913 is your Google verification code.", "482913"),
    ("Your code is 482913", "482913"),
    ("รหัส OTP ของคุณคือ 482913 ห้ามบอกใคร", "482913"),
    ("กรอกรหัสผ่าน: abc123", "abc123"),
    ("https://bank.top/v?otp=482913&id=9", "482913"),
])
def test_one_time_codes_are_masked_wherever_they_stand(text, secret):
    assert secret not in mask_pii(text)


def test_masking_keeps_the_rest_of_a_link_and_ordinary_numbers():
    assert mask_pii("https://bank.top/v?otp=482913&id=9") == "https://bank.top/v?otp=********&id=9"
    for harmless in ("Your PIN is required today", "The code 2024 review", "Room 1204 is ready"):
        assert mask_pii(harmless) == harmless


def test_secrets_inside_a_scanned_link_are_never_stored_or_returned():
    data = _scan(_on_canvas(_qr("https://evil-login.top/r?otp=482913&card=4532015112830366")))
    assert data["detected_urls"][0]["root_domain"] == "evil-login.top"
    stored = client.get(f"/api/v1/scan/{data['scan_id']}").text
    for body in (json.dumps(data), stored):
        assert "482913" not in body and "4532015112830366" not in body


# --- Speed on hostile input -----------------------------------------------------------------------

@pytest.mark.parametrize("unit", ["a-", "a.", "a@", "hi mum ", "กรุณายืนยันตัวตน"])
def test_longest_allowed_text_is_analyzed_quickly(unit):
    started = time.perf_counter()
    _scan_text((unit * 50000)[:50000])
    assert time.perf_counter() - started < 12  # took up to 35 s before; about 2 s now


# --- False alarms ---------------------------------------------------------------------------------

def test_ordinary_names_that_start_with_a_brand_are_not_lookalikes():
    for host in ("applebees.com", "applegate.com", "nortonhealthcare.org", "purchase.com"):
        assert find_lookalike_brand(host) is None, host
    for host in ("appleidlogin.com", "applesupport.xyz", "amazonprimerenewal.com", "chasebankverify.com"):
        assert find_lookalike_brand(host), host


def test_missing_space_after_full_stop_is_not_a_link():
    assert extract_urls("Confirm your payment.In case of trouble ask for help.It is free.") == []
    assert extract_urls("Open payment.in or PayPal-verify.Help or bit.ly/Abc") == ["payment.in", "PayPal-verify.Help", "bit.ly/Abc"]


# --- QR codes -------------------------------------------------------------------------------------

def test_qr_schemes_are_recognised_in_any_case():
    data = _scan(_on_canvas(_qr("SMSTO:+66999:hello")))
    assert "IND_EXECUTABLE_QR" in _codes(data)

    data = _scan(_on_canvas(_qr("HTTPS://EVIL-LOGIN.TOP/A")))
    finding = _codes(data)["IND_QUISHING_MISMATCH"]
    assert "directs your phone to an external website: evil-login.top" in finding["layman_explanation"]
    assert finding["box"] is not None


def test_the_suspicious_code_is_reported_when_there_are_several():
    data = _scan(_on_canvas(_qr("https://www.google.com"), _qr("https://paypal-verify.xyz/login")))
    assert "paypal-verify.xyz" in _codes(data)["IND_QUISHING_MISMATCH"]["layman_explanation"]


def test_harmless_qr_link_shows_its_destination_without_adding_risk():
    data = _scan(_on_canvas(_qr("https://www.google.com")))
    assert data["risk_assessment"]["composite_risk_score"] == 0
    assert "google.com" in _codes(data)["IND_QR_DESTINATION"]["layman_explanation"]


def test_opencv_fallback_reads_every_code(monkeypatch):
    monkeypatch.setattr(qr_decoder, "HAS_PYZBAR", False)
    found = qr_decoder.detect_and_decode_qr(np.array(_on_canvas(_qr("https://a.example"), _qr("https://b.example"))))
    assert {q["payload"] for q in found} == {"https://a.example", "https://b.example"}


# --- Explanations ---------------------------------------------------------------------------------

def test_link_findings_point_at_the_link():
    generate_all_samples()
    image = client.get("/api/v1/samples/sample-paypal-phish/image").content
    resp = client.post("/api/v1/scan", files={"file": ("s.png", image, "image/png")})
    codes = _codes(resp.json())
    for code in ("IND_THREAT_INTEL_MALICIOUS", "IND_BRAND_IMPERSONATION", "IND_LOOKALIKE_DOMAIN"):
        assert codes[code]["box"], code
    assert codes["IND_LOOKALIKE_DOMAIN"]["box"] == codes["IND_THREAT_INTEL_MALICIOUS"]["box"]


def test_overlay_numbers_match_the_finding_cards(monkeypatch):
    drawn = []
    import backend.services.xai_generator as xai
    original = xai.cv2.putText
    monkeypatch.setattr(xai.cv2, "putText", lambda img, text, *a, **k: drawn.append(text) or original(img, text, *a, **k))
    box = {"xmin": 0.1, "ymin": 0.3, "xmax": 0.5, "ymax": 0.4}
    other = {"xmin": 0.1, "ymin": 0.6, "xmax": 0.5, "ymax": 0.7}
    generate_visual_overlay(np.full((400, 800, 3), 255, np.uint8), {"indicators": [
        {"title": "Whole message", "weight": 10, "explanation": "", "box": None},
        {"title": "Link A", "weight": 20, "explanation": "", "box": box},
        {"title": "Link B", "weight": 30, "explanation": "", "box": dict(box)},
        {"title": "Other", "weight": 30, "explanation": "", "box": other},
    ]}, "overlaytest")
    assert sorted(t.split("]")[0] + "]" for t in drawn) == ["[2,3]", "[4]"]


def test_blank_screenshot_says_the_text_is_unclear():
    assessment = _scan(Image.new("RGB", (800, 600), "white"))["risk_assessment"]
    assert assessment["severity_tier"] == "LOW"
    assert assessment["executive_summary"].startswith("Image text unclear; results may be limited.")
    assert assessment["indicators"][0]["indicator_code"] == "IND_UNCLEAR_IMAGE"


def test_risky_results_are_never_labelled_low_risk():
    assessment = _scan(_on_canvas(_qr("https://paypal-verify.xyz/login")))["risk_assessment"]
    assert assessment["severity_tier"] in ("HIGH", "CRITICAL")
    assert "Low Risk" not in assessment["primary_category"]
    assert "Low Risk" not in assessment["executive_summary"]


def test_parcel_fee_is_not_called_a_loan():
    text = "DHL: your package is on hold due to an unpaid customs processing fee of $2.50. Pay within 24 hours to schedule redelivery."
    result = analyze_text_semantics(text, [])
    assert result["primary_category"] == "Delivery / Postal Phishing"
    assert not any("Loan" in f["title"] for f in result["category_findings"])


def test_pasted_paragraph_is_classified_sentence_by_sentence():
    text = "Hello Dr. Lee. Your account is suspended. Verify it at http://bank-check.xyz/a.html now! Thanks."
    assert split_sentences(text) == [
        "Hello Dr. Lee.", "Your account is suspended.", "Verify it at http://bank-check.xyz/a.html now!", "Thanks."
    ]
    rows = _scan_text(text)["risk_assessment"]["sentence_classifications"]
    assert [r["is_phishing_cue"] for r in rows] == [False, True, True, False]


# --- Robustness -----------------------------------------------------------------------------------

def test_simultaneous_scans_all_give_the_same_answer():
    image = Image.new("RGB", (900, 200), "white")
    ImageDraw.Draw(image).text((30, 60), "URGENT: verify your password at paypal-verify.xyz", fill="black", font_size=28)
    body = _png(image)
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(
            lambda _: client.post("/api/v1/scan", files={"file": ("a.png", body, "image/png")}).json(), range(6)
        ))
    assert len({r["ocr_extraction"]["raw_text"] for r in results}) == 1
    assert len({r["risk_assessment"]["composite_risk_score"] for r in results}) == 1


def test_ocr_module_accepts_newer_rapidocr_releases(monkeypatch):
    import rapidocr_onnxruntime.utils as r_utils
    monkeypatch.setattr(r_utils, "UpdateParameters", type("UpdateParameters", (), {}))
    ocr_engine._patch_rapidocr_keys_path()  # raised AttributeError and stopped the app on Python 3.12


@pytest.mark.parametrize("value, expected", [("abc", 24), ("-5", 24), ("", 24), ("0", 0), ("48", 48)])
def test_invalid_retention_setting_does_not_stop_the_app(monkeypatch, value, expected):
    monkeypatch.setenv("TELLBAIT_SCAN_TTL_HOURS", value)
    assert config._env_int("TELLBAIT_SCAN_TTL_HOURS", 24) == expected


@pytest.mark.parametrize("headers", [
    {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:3000"},
    {"Host": "127.0.0.1:8000", "Origin": "null"},
    {"Host": "127.0.0.1:8000", "Sec-Fetch-Site": "same-site"},
])
def test_pages_of_other_local_programs_cannot_post(headers):
    assert client.post("/api/v1/scan/text", json={"text": "hello there"}, headers=headers).status_code == 403


# --- Launcher -------------------------------------------------------------------------------------

@pytest.fixture
def health_server():
    servers = []

    def start(payload: dict, address: str = "127.0.0.1") -> int:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer((address, 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_launcher_recognises_only_tellbait(health_server):
    other = health_server({"status": "healthy", "service": "Another app"})
    own = health_server({"status": "healthy", "service": config.settings.PROJECT_NAME})
    assert launcher.is_tellbait_already_running(other) is False
    assert launcher.find_running_instance(own, 1) == own


def test_launcher_skips_a_port_used_on_all_interfaces(health_server):
    busy = health_server({}, address="0.0.0.0")
    assert launcher.find_available_port(busy, 20) != busy


# --- User interface -------------------------------------------------------------------------------

def test_every_demo_screenshot_has_a_button():
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    for sample in SAMPLE_METADATA:
        assert f'data-sample="{sample["id"]}"' in html, sample["id"]


def test_feedback_accuracy_is_asked_not_copied():
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert 'name="accuracy"' in html
    assert "perceived_accuracy_rating: accuracy" in script


def test_the_same_file_can_be_chosen_again_after_a_failed_scan():
    script = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert 'fileInput.addEventListener("click", () => { fileInput.value = ""; });' in script


# --- Fixed in v1.3.3 ------------------------------------------------------------------------------

def test_overlay_is_saved_in_a_folder_with_a_thai_name(tmp_path, monkeypatch):
    folder = tmp_path / "โปรแกรม"
    folder.mkdir()
    monkeypatch.setattr(config.settings, "ANNOTATED_DIR", folder)
    path = Path(generate_visual_overlay(np.full((200, 300, 3), 255, np.uint8), {"indicators": []}, "abc"))
    assert path.parent == folder
    with Image.open(path) as saved:
        assert saved.size == (300, 200)


@pytest.mark.parametrize("orientation, turn", [(3, Image.Transpose.ROTATE_180), (6, Image.Transpose.ROTATE_90),
                                               (8, Image.Transpose.ROTATE_270)])
def test_a_photo_stored_sideways_is_turned_upright(orientation, turn):
    upright = Image.new("RGB", (400, 200), "white")
    ImageDraw.Draw(upright).rectangle((0, 0, 100, 50), fill="black")  # dark corner at the top left
    exif = Image.Exif()
    exif[0x0112] = orientation
    out = io.BytesIO()
    upright.transpose(turn).save(out, "JPEG", exif=exif)

    result = process_and_save_image(out.getvalue())
    assert (result["width"], result["height"]) == (400, 200)
    assert result["np_image"][25, 50].max() < 60
    assert result["np_image"][175, 350].min() > 200


def test_a_16_bit_grey_picture_keeps_its_contents():
    grey = np.full((100, 200), 65535, np.uint16)
    grey[:50] = 20000
    result = process_and_save_image(_png(Image.fromarray(grey)))
    assert result["np_image"][10, 10].max() < 100
    assert result["np_image"][90, 10].min() > 250


def test_brand_domains_of_an_older_database_are_brought_up_to_date():
    with SessionLocal() as db:
        lazada = db.query(BrandModel).filter(BrandModel.brand_name == "Lazada Thailand").one()
        brand_id = lazada.brand_id
        lazada.domains = [BrandDomainModel(domain_pattern="old-address.example", is_primary=True)]
        db.commit()
    init_db()
    with SessionLocal() as db:
        lazada = db.query(BrandModel).filter(BrandModel.brand_name == "Lazada Thailand").one()
        assert lazada.brand_id == brand_id  # earlier scans still point at the same brand
        assert {d.domain_pattern for d in lazada.domains} == set(
            next(b["domains"] for b in COMPREHENSIVE_BRANDS if b["name"] == "Lazada Thailand"))
        assert [d.domain_pattern for d in lazada.domains if d.is_primary] == ["lazada.co.th"]
    result = _scan_text("Lazada: your order has shipped. Track it: https://www.lazada.co.th/orders")
    assert "IND_BRAND_IMPERSONATION" not in _codes(result)


@pytest.mark.parametrize("written, link", [
    ("Verify: hxxps://paypa1[.]com/login", "https://paypa1.com/login"),
    ("Go to hxxp[:]//evil-login[.]xyz now", "http://evil-login.xyz"),
    ("Open paypa1(.)com/login", "paypa1.com/login"),
])
def test_links_broken_on_purpose_are_still_read(written, link):
    assert extract_urls(written) == [link]


def test_a_broken_link_scores_like_the_real_one_and_is_marked():
    assert _scan_text("Verify: hxxps://paypa1[.]com/login")["risk_assessment"]["composite_risk_score"] == \
        _scan_text("Verify: https://paypa1.com/login")["risk_assessment"]["composite_risk_score"] > 50
    found = [{"full_url": "https://paypa1.com/login", "source_type": "OCR_TEXT"}]
    box = {"xmin": 0.1, "ymin": 0.1, "xmax": 0.9, "ymax": 0.2}
    locate_urls(found, [{"text": "Verify: hxxps://paypa1[.]com/login", "box": box}], [])
    assert found[0]["box"]["xmin"] > 0.1


def test_a_google_sites_page_is_not_trusted_as_google():
    phish = _scan_text("Your PayPal account is limited. Restore access: https://sites.google.com/view/paypal-restore")
    assert {"IND_FREE_HOSTING_ABUSE", "IND_BRAND_IMPERSONATION"} <= set(_codes(phish))
    assert phish["risk_assessment"]["severity_tier"] in ("HIGH", "CRITICAL")
    assert "Fake PayPal Impersonation" in [i["title"] for i in phish["risk_assessment"]["indicators"]]
    # A class page is mentioned as free hosting, but not as an imitation of Google
    harmless = _scan_text("Our class page is at https://sites.google.com/view/grade5")
    assert harmless["risk_assessment"]["severity_tier"] == "LOW"
    assert set(_codes(harmless)) == {"IND_FREE_HOSTING_ABUSE"}


def test_a_shared_form_is_no_place_for_a_password():
    phish = _scan_text("Dear staff, confirm your password at https://docs.google.com/forms/d/e/1FAx/viewform")
    assert "IND_REQUEST_VIA_UNTRUSTED_LINK" in _codes(phish)
    assert phish["risk_assessment"]["severity_tier"] == "MEDIUM"
    harmless = _scan_text("Please answer our class survey: https://docs.google.com/forms/d/e/1FAx/viewform")
    assert harmless["risk_assessment"]["composite_risk_score"] == 0


@pytest.mark.parametrize("text, secret", [
    ("OTP: 482 913", "913"),
    ("Your WhatsApp code: 123-456", "456"),
    ("482-913 is your verification code", "913"),
    ("รหัส OTP คือ 482 913", "913"),
    ("PIN 4821 7730", "7730"),
    ("passwd=abc123", "abc123"),
    ("contraseña: gato123", "gato123"),
    ("Mot de passe : chat123", "chat123"),
    ("Passwort: hund123", "hund123"),
    ("密码：mao123", "mao123"),
    ("パスワード：neko123", "neko123"),
])
def test_codes_in_two_halves_and_other_password_labels_are_masked(text, secret):
    assert secret not in mask_pii(text)


@pytest.mark.parametrize("text", [
    "Call 081-234-5678 for help", "Order 123-456 has shipped", "Meet at gate 12 at 10 30",
])
def test_ordinary_numbers_are_not_masked(text):
    assert mask_pii(text) == text


# --- Fixed in v1.3.4 ------------------------------------------------------------------------------

@pytest.mark.parametrize("message", [
    "Your PayPal account is limited. Confirm your password: https://paypal-check.xyz/login",
    "Your PayPal account is limited. Confirm your password: hxxps://paypal-check[.]xyz/login",
    "Your PayPal account is limited. Reset your password\nhttps://paypa1.com/login9",
    "Your PayPal account is limited. Enter your PIN: www.paypal-check.xyz/a1",
])
def test_a_link_after_a_password_label_is_still_checked(message):
    """The link was masked as if it were the password, so it was never checked."""
    data = _scan_text(message)
    assert len(data["detected_urls"]) == 1
    assert data["risk_assessment"]["severity_tier"] in ("HIGH", "CRITICAL")


def test_an_official_link_after_a_password_label_stays_low():
    data = _scan_text("Google: reset your password: https://accounts.google.com/reset")
    assert data["detected_urls"][0]["root_domain"] == "google.com"
    assert data["risk_assessment"]["severity_tier"] == "LOW"


@pytest.mark.parametrize("secret", ["Hunter2.9x", "p4ss.word!", "http://hunter2", "https://a.com,hunter2"])
def test_a_password_that_resembles_a_link_is_still_masked(secret):
    assert secret not in mask_pii(f"password: {secret}")


def test_secrets_inside_a_link_after_a_label_are_masked():
    assert mask_pii("Your OTP: https://evil-login.top/r?otp=482913") == "Your OTP: https://evil-login.top/r?otp=********"
