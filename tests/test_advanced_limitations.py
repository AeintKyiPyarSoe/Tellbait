"""
Test Suite for Advanced Capability Upgrades & Limitation Mitigation in Tellbait.
Verifies:
1. Safe URL unshortening with SSRF protection
2. Shannon entropy calculation for DGA / randomized phishing domains
3. Disposable free cloud hosting detection
4. Visually truncated URL detection
5. Conversational scam archetypes ("Hi Mum / Lost Phone" emergency scams)
6. Work-from-home / task scam detection
7. Law enforcement & government authority extortion
8. Degraded image enhancement (CLAHE + Unsharp Mask)
9. Risk engine integration for modern scam indicators
"""

import socket

import pytest
from PIL import Image, ImageDraw, ImageFilter
from backend.services.url_analyzer import (
    calculate_shannon_entropy,
    is_private_ip,
    safely_unshorten_url,
    is_url_truncated,
    parse_url_components,
    analyze_extracted_urls
)
from backend.services.nlp_analyzer import (
    classify_sentence,
    analyze_text_semantics
)
from backend.services.image_preprocessor import enhance_image_for_ocr
from backend.services.risk_engine import calculate_scam_risk

def test_shannon_entropy_calculation():
    # Low entropy standard domains
    assert calculate_shannon_entropy("apple") < 2.5
    assert calculate_shannon_entropy("google") < 2.5
    assert calculate_shannon_entropy("bank") < 2.5

    # High entropy randomized DGA domains
    high_ent = calculate_shannon_entropy("w8x9z4k2p1m0a")
    assert high_ent >= 3.0

def test_free_hosting_abuse_detection():
    url = "https://kbank-verify-auth.firebaseapp.com/login"
    props = parse_url_components(url)
    assert props["is_free_hosting"] is True

    url2 = "https://apple-id-verify.pages.dev"
    props2 = parse_url_components(url2)
    assert props2["is_free_hosting"] is True

    url_normal = "https://www.apple.com"
    props_normal = parse_url_components(url_normal)
    assert props_normal["is_free_hosting"] is False

def test_truncated_url_detection():
    assert is_url_truncated("https://kbank.co.th/security-upd...") is True
    assert is_url_truncated("https://paypal-verify.com/login…") is True
    assert is_url_truncated("https://paypal.com/signin") is False

def test_ssrf_guard_blocks_private_ips(monkeypatch):
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("localhost") is True
    # Public domains should not be flagged as private (DNS is faked: the tests stay offline)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))])
    assert is_private_ip("dns.google") is False

def test_conversational_hi_mum_scam():
    # English "Hi Mum"
    en_msg = "Hi mum, I dropped my phone in the sink. This is my new number. Could you pay a bill for me?"
    nlp_en = analyze_text_semantics(en_msg, [])
    assert nlp_en["has_family_impersonation"] is True
    assert nlp_en["is_phishing_text"] is True

    # Thai Family Impersonation
    th_msg = "แม่จ๋า จำลูกได้ไหม โทรศัพท์พังตกน้ำ นี่เบอร์ใหม่ ช่วยโอนเงินให้ก่อนได้ไหม"
    nlp_th = analyze_text_semantics(th_msg, [])
    assert nlp_th["has_family_impersonation"] is True
    assert nlp_th["is_phishing_text"] is True
    assert "แอบอ้างคนในครอบครัว" in nlp_th["primary_category"]

def test_fake_task_job_scam():
    en_job = "Work from home! Daily salary $300-$500. Rate products on Telegram to earn guaranteed income."
    nlp_job = analyze_text_semantics(en_job, [])
    assert nlp_job["has_job_task_scam"] is True
    assert nlp_job["is_phishing_text"] is True

    th_job = "รับสมัครงานออนไลน์ ทำงานที่บ้าน รายได้วันละ 1,500 บาท กดรับออเดอร์ แอดไลน์ @fastjob"
    nlp_th_job = analyze_text_semantics(th_job, [])
    assert nlp_th_job["has_job_task_scam"] is True
    assert nlp_th_job["is_phishing_text"] is True

def test_government_police_extortion_scam():
    th_gov = "หมายศาล สำนักงานตำรวจแห่งชาติ ท่านมีส่วนพัวพันในคดีฟอกเงินและบัญชีม้า ต้องโอนเงินตรวจสอบทันที"
    nlp_gov = analyze_text_semantics(th_gov, [])
    assert nlp_gov["has_gov_extortion"] is True
    assert nlp_gov["text_phishing_score"] >= 60

def test_degraded_image_enhancement():
    # Create blurry low-contrast image with text
    img = Image.new("RGB", (300, 100), color=(200, 200, 200))
    draw = ImageDraw.Draw(img)
    draw.text((20, 30), "PAYPAL VERIFICATION", fill=(170, 170, 170))
    blurred = img.filter(ImageFilter.GaussianBlur(radius=1.5))

    enhanced = enhance_image_for_ocr(blurred)
    assert enhanced is not None
    assert enhanced.size == blurred.size

def test_risk_engine_advanced_indicators():
    # Composite risk calculation with new indicators
    url_results = [
        {
            "full_url": "https://secure-login.pages.dev/auth",
            "root_domain": "pages.dev",
            "netloc": "secure-login.pages.dev",
            "public_suffix": "dev",
            "subdomain_depth": 1,
            "is_homoglyph": False,
            "is_ip_host": False,
            "is_suspicious_tld": False,
            "is_shortener": False,
            "has_brand_in_subdomain": False,
            "is_high_entropy": True,
            "entropy": 3.6,
            "is_free_hosting": True,
            "is_truncated": False,
            "unshortened_url": None,
            "unshortened_domain": None,
            "source_type": "OCR_TEXT",
            "threat_status": "SUSPICIOUS",
            "threat_score": 75
        }
    ]
    nlp_results = analyze_text_semantics(
        "Hi mum, lost my phone, this is my new number. Need money urgently for a bill.",
        []
    )
    risk_res = calculate_scam_risk(
        cv_objects=[],
        brand_integrity={"is_authentic_match": False},
        url_results=url_results,
        nlp_results=nlp_results,
        qr_detections=[]
    )
    codes = [ind["code"] for ind in risk_res["indicators"]]
    assert "IND_FREE_HOSTING_ABUSE" in codes
    assert "IND_FAMILY_IMPERSONATION" in codes
    assert risk_res["composite_risk_score"] >= 50
    assert risk_res["severity_tier"] in ("HIGH", "CRITICAL")
