"""
Automated Integration Tests for Copied Text Scanning (POST /api/v1/scan/text).
"""

import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.database.connection import init_db

init_db()
client = TestClient(app)

def test_text_scan_phishing_english():
    """
    Test direct text scanning of an urgent English phishing email / SMS.
    """
    payload = {
        "text": (
            "URGENT: Your PayPal account has been limited due to suspicious activity. "
            "Please click here immediately to restore access: "
            "http://paypal-account-security-update.xyz/login before 24 hours pass."
        )
    }

    resp = client.post("/api/v1/scan/text", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assert data["scan_id"] is not None
    assert data["processing_status"] == "COMPLETED"
    assert data["raw_image_url"] is None
    assert data["annotated_image_url"] is None

    assessment = data["risk_assessment"]
    assert assessment is not None
    assert assessment["composite_risk_score"] >= 60
    assert assessment["severity_tier"] in ("HIGH", "CRITICAL")
    assert len(assessment["indicators"]) > 0

    # Ensure URLs and brand indicators were extracted directly from the text
    assert len(data["detected_urls"]) >= 1
    assert any("paypal-account-security-update.xyz" in u["full_url"] for u in data["detected_urls"])
    assert any("PayPal" in ind["title"] or "PayPal" in ind["layman_explanation"] for ind in assessment["indicators"])

    # Verify sentence classifications exist
    sentences = assessment.get("sentence_classifications", [])
    assert len(sentences) >= 1
    assert any(s["is_phishing_cue"] for s in sentences)

    # Verify retrieval by scan ID
    scan_id = data["scan_id"]
    get_resp = client.get(f"/api/v1/scan/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id
    assert get_resp.json()["raw_image_url"] is None


def test_text_scan_thai_urgent_scam():
    """
    Test direct text scanning of a Thai SMS scam with bank impersonation and urgent coercion.
    """
    payload = {
        "text": (
            "ธนาคารกสิกรไทยแจ้งเตือน: บัญชีของท่านถูกระงับชั่วคราวเนื่องจากตรวจพบกิจกรรมผิดปกติ "
            "กรุณายืนยันตัวตนด่วนที่ http://kbank-verify-account.co ภายใน 24 ชั่วโมง "
            "มิฉะนั้นบัญชีจะถูกปิดและอายัดเงินถาวร"
        )
    }

    resp = client.post("/api/v1/scan/text", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assessment = data["risk_assessment"]
    assert assessment is not None
    assert "th" in assessment["detected_languages"]
    assert assessment["is_language_supported"] is True
    assert assessment["composite_risk_score"] >= 50
    assert assessment["severity_tier"] in ("HIGH", "CRITICAL")

    # Thai sentence cues detected
    sentences = assessment.get("sentence_classifications", [])
    assert len(sentences) >= 1
    assert any(s["is_phishing_cue"] for s in sentences)


def test_text_scan_benign_message():
    """
    Test direct text scanning of a benign everyday conversational text message.
    """
    payload = {
        "text": "Hi Dad, I will finish work around 6:30 PM. Would you like me to pick up some groceries on the way home?"
    }

    resp = client.post("/api/v1/scan/text", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assessment = data["risk_assessment"]
    assert assessment is not None
    assert assessment["composite_risk_score"] < 40
    assert assessment["severity_tier"] == "LOW"

    # Mandatory Guardrail: Low tier summary must never declare "Safe" or "Clean"
    summary = assessment["executive_summary"]
    assert "Safe" not in summary
    assert "Clean" not in summary
    assert "Few" in summary or "low" in summary.lower()


def test_text_scan_pii_sanitization():
    """
    Test that credit card numbers and passwords are masked before storage.
    """
    payload = {
        "text": "Please confirm payment with card 4532-0151-1283-0366 and password: SecretPassword123 immediately."
    }

    resp = client.post("/api/v1/scan/text", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    # The stored text in ocr_extraction should mask sensitive card and password data
    extracted_text = data["ocr_extraction"]["raw_text"]
    assert "4532-0151-1283-0366" not in extracted_text
    assert "****-****-****-0366" in extracted_text
    assert "SecretPassword123" not in extracted_text
    assert "********" in extracted_text


def test_text_scan_validation_errors():
    """
    Test input validation on empty, whitespace, and undersized text payloads.
    """
    # Empty string (violates min_length=3)
    resp = client.post("/api/v1/scan/text", json={"text": ""})
    assert resp.status_code == 422

    # Below min_length
    resp = client.post("/api/v1/scan/text", json={"text": "ab"})
    assert resp.status_code == 422

    # Whitespace only
    resp = client.post("/api/v1/scan/text", json={"text": "   "})
    assert resp.status_code == 400
    assert "cannot be empty" in resp.json()["detail"]


def test_text_scan_unsupported_language():
    """
    Test detection of unsupported language in copied text.
    """
    payload = {
        "text": "Внимание! Ваш банковский счет заблокирован. Пожалуйста, подтвердите данные."
    }

    resp = client.post("/api/v1/scan/text", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assessment = data["risk_assessment"]
    assert assessment["is_language_supported"] is False
    assert len(assessment["unsupported_languages"]) > 0
    assert assessment["language_warning"] is not None
