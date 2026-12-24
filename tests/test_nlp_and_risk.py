"""
Unit tests for NLP Intent Analysis and Scam Risk Engine.
Verifies FR-NLP-02, FR-RSK-01 to FR-RSK-07, and AC-RSK-01 to AC-RSK-03.
"""

from backend.services.nlp_analyzer import analyze_text_semantics
from backend.services.risk_engine import calculate_scam_risk

def test_nlp_urgency_detection():
    text = "URGENT: Your account has been suspended! Immediate action required within 24 hours."
    res = analyze_text_semantics(text, [])
    assert res["has_urgency"] is True
    assert len(res["urgency_phrases"]) >= 1

def test_nlp_reward_detection():
    text = "Congratulations! You have won a $1,000 Walmart Gift Card. Claim your reward now."
    res = analyze_text_semantics(text, [])
    assert res["has_reward"] is True
    assert res["primary_category"] == "Prize / Lottery Scam"

def test_risk_calculation_critical_phishing():
    # Scenario: Brand mismatch + Suspicious URL + Urgency + Password field
    brand_integrity = {
        "has_brand": True,
        "brand_name": "PayPal",
        "is_impersonation": True,
        "is_authentic_match": False,
        "mismatched_urls": ["https://paypal-update.xyz"]
    }
    url_results = [
        {"root_domain": "paypal-update.xyz", "is_suspicious_tld": True, "threat_status": "SUSPICIOUS"}
    ]
    nlp_results = {
        "has_urgency": True,
        "has_credential_request": True,
        "has_financial_request": False,
        "has_reward": False
    }
    cv_objects = [
        {"object_class": "password_field", "confidence": 0.9}
    ]
    
    risk = calculate_scam_risk(cv_objects, brand_integrity, url_results, nlp_results, [])
    
    assert risk["composite_risk_score"] >= 76
    assert risk["severity_tier"] == "CRITICAL"
    assert len(risk["indicators"]) >= 3

def test_risk_engine_safety_guardrail_never_claims_safe():
    # Scenario: Low-risk input (no triggers fired)
    brand_integrity = {"has_brand": False, "is_impersonation": False, "is_authentic_match": False}
    risk = calculate_scam_risk([], brand_integrity, [], {"has_urgency": False}, [])
    
    assert risk["composite_risk_score"] <= 25
    assert risk["severity_tier"] == "LOW"
    # Strict safety guardrail verification (AC-RSK-03)
    assert "safe" not in risk["executive_summary"].lower().split()[0]  # Doesn't begin with "Safe"
    assert "few scam indicators were detected" in risk["executive_summary"].lower()
    assert "always verify" in risk["executive_summary"].lower()

def test_real_world_invoice_scam_classification():
    text = (
        "Geek Squad Tech Support\n"
        "Invoice #GS-991208\n"
        "Your annual subscription was auto-renewed for $399.00 USD.\n"
        "The amount was charged to your account.\n"
        "If you did not authorize this charge, call our support team toll-free at +1 (800) 555-0199 within 24 hours to cancel."
    )
    res = analyze_text_semantics(text, [])
    assert res["is_phishing_text"] is True
    assert res["primary_category"] == "Fake Invoice / Tech Support Scam"
    assert len(res["extracted_phones"]) >= 1
    assert any("Invoice" in t for t in res["detected_threat_types"])

def test_real_world_usps_smishing_classification():
    text = (
        "USPS Notice: Your package #US-98124 cannot be delivered due to incomplete street address.\n"
        "Action required: Update your delivery address within 12 hours or package will be returned to sender.\n"
        "Click here: https://usps-redelivery-address.xyz/track"
    )
    res = analyze_text_semantics(text, [])
    assert res["is_phishing_text"] is True
    assert res["has_delivery"] is True
    assert res["has_urgency"] is True
    assert res["text_phishing_score"] >= 50

def test_real_world_apple_credential_theft():
    text = (
        "Apple Security Alert: Your Apple ID has been temporarily locked due to multiple unauthorized login attempts.\n"
        "Please enter your password and verify your credentials immediately to restore access."
    )
    res = analyze_text_semantics(text, [])
    assert res["is_phishing_text"] is True
    assert res["has_credential_request"] is True
    assert res["has_urgency"] is True
    assert res["primary_category"] == "Account Verification Phishing"

def test_real_world_benign_text_classification():
    text = (
        "Meeting Agenda:\n"
        "Weekly engineering sync tomorrow at 10 AM.\n"
        "Please review the attached project documentation before the call."
    )
    res = analyze_text_semantics(text, [])
    assert res["is_phishing_text"] is False
    assert res["text_phishing_score"] == 0
    assert res["primary_category"] == "General / Low Risk"
