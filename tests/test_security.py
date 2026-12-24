"""
Security regression tests: request origin checks, upload hardening, SSRF guards,
PII masking, storage isolation and privacy purging.
"""

import io
import os
import time
import struct
import zlib
from pathlib import Path

import pytest
from PIL import Image
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import settings
from backend.database.connection import SessionLocal
from backend.database.purge_daemon import (
    run_purge_cycle, sweep_orphaned_files, is_inside_storage, purge_old_scan_records
)
from backend.database.models import ScanModel
from backend.services import url_analyzer
from backend.services.url_analyzer import is_private_ip, safely_unshorten_url
from backend.services.ocr_engine import mask_pii, mask_tokens, is_thai_national_id

client = TestClient(app)


def _png_bytes(size=(320, 200), color=(255, 255, 255)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Browser-facing protections
# ---------------------------------------------------------------------------

def test_no_cors_headers_are_emitted():
    resp = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers}


def test_cors_preflight_from_other_site_is_not_approved():
    resp = client.options(
        "/api/v1/scan/text",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}
    )
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers}


def test_cross_site_post_is_rejected():
    resp = client.post(
        "/api/v1/scan/text",
        json={"text": "hello world this is a test"},
        headers={"Origin": "https://evil.example"}
    )
    assert resp.status_code == 403

    resp2 = client.post(
        "/api/v1/scan/text",
        json={"text": "hello world this is a test"},
        headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert resp2.status_code == 403


def test_same_origin_post_is_accepted():
    resp = client.post(
        "/api/v1/scan/text",
        json={"text": "See you at lunch tomorrow at noon."},
        headers={"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin"}
    )
    assert resp.status_code == 201


def test_unknown_host_header_is_rejected_dns_rebinding():
    resp = client.get("/api/v1/health", headers={"Host": "attacker.example"})
    assert resp.status_code == 400


def test_security_headers_present():
    resp = client.get("/")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-eval" not in csp

    api = client.get("/api/v1/health")
    assert api.headers["cache-control"] == "no-store"


def test_frontend_makes_no_third_party_requests():
    html = (settings.FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    assert "googleapis" not in html
    assert "http://" not in html.replace("http://www.w3.org", "").replace("http://bank-update.xyz", "")


def test_frontend_never_injects_unescaped_server_text():
    """Every template interpolation of server data must be numeric or go through escapeHtml()."""
    import re
    js = (settings.FRONTEND_DIR / "js" / "app.js").read_text(encoding="utf-8")
    risky = re.findall(r"\$\{\s*(?:ind|s|act|data|assessment)\.[a-zA-Z_.]+\s*\}", js)
    assert risky == [], f"raw interpolation of server data: {risky}"
    inspector = (settings.FRONTEND_DIR / "js" / "canvas_inspector.js").read_text(encoding="utf-8")
    # In the inspector, untrusted text may only be assigned through textContent
    for raw in ("${ind.title}</", "${reason}</", "${shortTitle}</"):
        assert raw not in inspector


def test_html_in_scanned_text_is_returned_as_plain_data():
    payload = '<img src=x onerror=alert(1)> URGENT: verify your account at http://paypal-login.xyz'
    resp = client.post("/api/v1/scan/text", json={"text": payload})
    assert resp.status_code == 201
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_id", ["1", "abc", "..%2f..%2fwindows", "' OR 1=1 --", "x" * 500])
def test_malformed_scan_ids_are_rejected(bad_id):
    assert client.get(f"/api/v1/scan/{bad_id}").status_code in (404, 422)
    assert client.get(f"/api/v1/scan/{bad_id}/image").status_code in (404, 422)
    assert client.post(f"/api/v1/feedback/{bad_id}", json={"is_helpful": True}).status_code in (404, 422)


def test_unknown_but_wellformed_scan_id_is_404():
    assert client.get("/api/v1/scan/00000000-0000-4000-8000-000000000000").status_code == 404


def test_history_limit_is_bounded():
    assert client.get("/api/v1/scan/history/recent?limit=100000").status_code == 422
    assert client.get("/api/v1/scan/history/recent?limit=-1").status_code == 422
    assert client.get("/api/v1/scan/history/recent?limit=5").status_code == 200


def test_feedback_comment_length_is_bounded():
    scan = client.post("/api/v1/scan/text", json={"text": "Lunch at noon tomorrow?"}).json()
    resp = client.post(
        f"/api/v1/feedback/{scan['scan_id']}",
        json={"is_helpful": True, "user_comment": "x" * 5000}
    )
    assert resp.status_code == 422


def test_text_scan_length_is_bounded():
    resp = client.post("/api/v1/scan/text", json={"text": "a" * (settings.MAX_TEXT_SCAN_CHARS + 1)})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Upload hardening
# ---------------------------------------------------------------------------

def test_non_image_upload_rejected():
    resp = client.post("/api/v1/scan", files={"file": ("evil.png", b"MZ\x90\x00 this is not an image", "image/png")})
    assert resp.status_code == 415


def test_fake_png_with_valid_magic_bytes_rejected_without_leaking_internals():
    resp = client.post(
        "/api/v1/scan",
        files={"file": ("x.png", b"\x89PNG\r\n\x1a\n" + b"garbage" * 50, "image/png")}
    )
    assert resp.status_code == 400
    detail = resp.json()["detail"]
    assert "Traceback" not in detail and "PIL" not in detail and "cannot identify" not in detail


def test_oversized_upload_rejected():
    big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (settings.MAX_UPLOAD_SIZE_BYTES + 10)
    resp = client.post("/api/v1/scan", files={"file": ("big.png", big, "image/png")})
    assert resp.status_code == 413


def _png_header_only(width: int, height: int) -> bytes:
    """A syntactically valid PNG that *declares* huge dimensions (decompression-bomb probe)."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00" * 64)) + chunk(b"IEND", b"")


def test_decompression_bomb_rejected_before_decoding():
    bomb = _png_header_only(60000, 60000)  # 3.6 gigapixels declared in a few hundred bytes
    started = time.time()
    resp = client.post("/api/v1/scan", files={"file": ("bomb.png", bomb, "image/png")})
    assert resp.status_code in (400, 413)
    assert time.time() - started < 5


def test_client_filename_is_never_used_as_a_path():
    before = set(os.listdir(settings.UPLOAD_DIR))
    resp = client.post(
        "/api/v1/scan",
        files={"file": ("..\\..\\..\\evil:stream<>|?.png", _png_bytes(), "image/png")}
    )
    assert resp.status_code == 201
    new_files = set(os.listdir(settings.UPLOAD_DIR)) - before
    assert len(new_files) == 1
    name = new_files.pop()
    assert "evil" not in name and ".." not in name
    assert not (settings.BASE_DIR / "evil.png").exists()


def test_two_scans_of_same_image_do_not_share_files():
    data = _png_bytes(color=(250, 250, 250))
    a = client.post("/api/v1/scan", files={"file": ("a.png", data, "image/png")}).json()
    b = client.post("/api/v1/scan", files={"file": ("b.png", data, "image/png")}).json()
    assert a["scan_id"] != b["scan_id"]
    # Deleting one scan must not break the other one's images
    assert client.delete(f"/api/v1/scan/{a['scan_id']}").status_code == 204
    assert client.get(f"/api/v1/scan/{a['scan_id']}").status_code == 404
    assert client.get(b["raw_image_url"]).status_code == 200
    assert client.get(b["annotated_image_url"]).status_code == 200


def test_image_endpoint_only_serves_files_inside_storage():
    assert is_inside_storage(settings.UPLOAD_DIR / "something.png")
    assert not is_inside_storage(Path("C:/Windows/win.ini"))
    assert not is_inside_storage(settings.UPLOAD_DIR / ".." / ".." / "sdcv.db")


# ---------------------------------------------------------------------------
# SSRF protection of the short-link expander
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "127.0.0.1", "localhost", "0.0.0.0", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "169.254.169.254", "100.64.0.1", "[::1]", "::ffff:127.0.0.1", "this-host-does-not-exist.invalid"
])
def test_ssrf_guard_blocks_internal_and_unresolvable_hosts(host):
    assert is_private_ip(host) is True


def test_unshortener_is_disabled_by_setting(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_URL_UNSHORTENING", False)
    assert safely_unshorten_url("https://bit.ly/abc") is None


def test_unshortener_never_contacts_non_shortener_hosts(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_URL_UNSHORTENING", True)
    contacted = []

    class Boom:
        def __init__(self, hostname, ip, timeout):
            contacted.append(hostname)
            raise AssertionError("network access attempted")

    monkeypatch.setattr(url_analyzer, "_PinnedHTTPSConnection", Boom)
    monkeypatch.setattr(url_analyzer, "_resolve_public_ips", lambda h: ["93.184.216.34"])
    for target in ["http://127.0.0.1:8000/api/v1/scan/history/recent", "http://192.168.1.1/admin",
                   "https://evil-phish.example/login", "file:///C:/Windows/win.ini", "http://169.254.169.254/latest/meta-data"]:
        assert safely_unshorten_url(target) is None
    assert contacted == []


def test_unshortener_reads_redirect_without_following_it(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_URL_UNSHORTENING", True)
    contacted = []

    class FakeResp:
        status = 301
        def getheader(self, name):
            return "https://paypa1-login.xyz/verify" if name == "Location" else None

    class FakeConn:
        def __init__(self, hostname, ip, timeout):
            contacted.append(hostname)
        def request(self, *a, **k):
            pass
        def getresponse(self):
            return FakeResp()
        def close(self):
            pass

    monkeypatch.setattr(url_analyzer, "_PinnedHTTPSConnection", FakeConn)
    monkeypatch.setattr(url_analyzer, "_resolve_public_ips", lambda h: ["67.199.248.10"])
    assert safely_unshorten_url("bit.ly/abc123") == "https://paypa1-login.xyz/verify"
    # Only the shortener was contacted; the phishing destination never was
    assert contacted == ["bit.ly"]


def test_unshortener_refuses_shortener_resolving_to_private_address(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_URL_UNSHORTENING", True)
    monkeypatch.setattr(url_analyzer, "_resolve_public_ips", lambda h: [])
    assert safely_unshorten_url("https://bit.ly/abc") is None


# ---------------------------------------------------------------------------
# PII handling
# ---------------------------------------------------------------------------

def test_pii_masking_covers_cards_ids_and_codes():
    assert "378282246310005" not in mask_pii("amex 378282246310005")          # 15-digit card
    assert "482913" not in mask_pii("Your OTP is 482913")
    assert is_thai_national_id("1-1017-00230-70-8") == is_thai_national_id("1101700230708")
    # Ordinary sentences are not mangled
    assert mask_pii("Enter your PIN to continue.") == "Enter your PIN to continue."
    assert mask_pii("Call 081-234-5678 today") == "Call 081-234-5678 today"


def test_ocr_tokens_are_masked_before_storage():
    sanitized = mask_pii("card 4532-0151-1283-0366 ok")
    tokens = [{"text": "card"}, {"text": "4532-0151-1283-0366"}, {"text": "ok"}]
    safe = mask_tokens(tokens, sanitized)
    assert [t["text"] for t in safe] == ["card", "****", "ok"]


def test_stored_scan_never_contains_raw_card_number():
    text = "Refund issued to card 4532-0151-1283-0366. Your password: Hunter2Secret!"
    scan = client.post("/api/v1/scan/text", json={"text": text}).json()
    blob = client.get(f"/api/v1/scan/{scan['scan_id']}").text
    assert "4532-0151-1283-0366" not in blob
    assert "Hunter2Secret" not in blob


# ---------------------------------------------------------------------------
# Privacy purge
# ---------------------------------------------------------------------------

def test_orphaned_storage_files_are_swept():
    stale = settings.UPLOAD_DIR / "stale_orphan_test.png"
    fresh = settings.UPLOAD_DIR / "fresh_orphan_test.png"
    stale.write_bytes(b"x")
    fresh.write_bytes(b"x")
    old = time.time() - (settings.IMAGE_TTL_MINUTES * 60 + 120)
    os.utime(stale, (old, old))
    sweep_orphaned_files()
    assert not stale.exists()
    assert fresh.exists()
    fresh.unlink()


def test_expired_images_are_purged_and_endpoint_returns_gone():
    from datetime import datetime, timedelta, timezone
    scan = client.post("/api/v1/scan", files={"file": ("p.png", _png_bytes(), "image/png")}).json()
    with SessionLocal() as db:
        record = db.query(ScanModel).filter(ScanModel.scan_id == scan["scan_id"]).one()
        raw_path = Path(record.image.storage_uri)
        assert raw_path.exists()
        record.image.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
        db.commit()
        run_purge_cycle(db)
    assert not raw_path.exists()
    assert client.get(f"/api/v1/scan/{scan['scan_id']}/image?type=raw").status_code == 410
    assert client.get(f"/api/v1/scan/{scan['scan_id']}").json()["raw_image_url"] is None


def test_old_scan_records_are_deleted_after_retention():
    from datetime import datetime, timedelta, timezone
    scan = client.post("/api/v1/scan/text", json={"text": "Old private message to be forgotten"}).json()
    with SessionLocal() as db:
        record = db.query(ScanModel).filter(ScanModel.scan_id == scan["scan_id"]).one()
        record.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=settings.SCAN_RECORD_TTL_HOURS + 1)
        db.commit()
        assert purge_old_scan_records(db) >= 1
    assert client.get(f"/api/v1/scan/{scan['scan_id']}").status_code == 404
