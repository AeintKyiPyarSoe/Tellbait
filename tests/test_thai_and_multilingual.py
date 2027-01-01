"""
Test Suite for Multilingual Phishing Detection & Thai Language Support.
Verifies Thai OCR extraction, PyThaiNLP word segmentation, Thai social engineering patterns,
and cross-lingual text classification across Spanish, French, and English.
"""

import pytest
from PIL import Image, ImageDraw, ImageFont
from backend.services.nlp_analyzer import (
    classify_sentence,
    analyze_text_semantics,
    detect_languages,
    analyze_languages
)
from backend.services.ocr_engine import extract_text_from_image
from backend.services.risk_engine import calculate_scam_risk

def test_language_detection_heuristics():
    assert "th" in detect_languages("ระงับบัญชีของคุณชั่วคราว")
    assert "en" in detect_languages("URGENT: Verify your account immediately")
    assert "es" in detect_languages("¡Urgente! Su cuenta bancaria ha sido suspendida")
    assert "ja" in detect_languages("アカウント停止のお知らせ")
    assert "zh" in detect_languages("账户被冻结，请立即处理")

def test_thai_credential_phishing_sentence():
    sentence = "ระงับบัญชีของคุณชั่วคราว กรุณาคลิกลิงก์เพื่อยืนยันตัวตน"
    res = classify_sentence(sentence)
    assert res["is_phishing_cue"] is True
    assert res["weight"] >= 20
    assert "ขโมยข้อมูล" in res["category"] or "เร่งรัด" in res["category"]
    assert "ยืนยันตัวตน" in res["explanation"] or "ตื่นตระหนก" in res["explanation"]

def test_thai_delivery_smishing_sentence():
    sentence = "พัสดุของคุณตกค้าง ไม่สามารถจัดส่งได้ กรุณาชำระค่าธรรมเนียม 35 บาท"
    res = classify_sentence(sentence)
    assert res["is_phishing_cue"] is True
    assert "พัสดุตกค้าง" in res["category"]
    assert res["threat_level"] in ("HIGH", "CRITICAL")
    assert res["weight"] >= 20

def test_thai_fake_loan_scheme_sentence():
    sentence = "ยินดีด้วย คุณได้รับสิทธิ์เงินกู้ด่วนอนุมัติทันที 100,000 บาท ดอกเบี้ยต่ำ 0.5% แอดไลน์ @fastloan"
    res = classify_sentence(sentence)
    assert res["is_phishing_cue"] is True
    assert "สินเชื่อปลอม" in res["category"] or "รางวัล" in res["category"]
    assert res["weight"] >= 20

def test_thai_benign_text():
    sentence = "สวัสดีครับ วันนี้มีประชุมสรุปผลงานเวลา 14:00 น. ที่ห้องประชุมใหญ่"
    res = classify_sentence(sentence)
    assert res["is_phishing_cue"] is False
    assert res["category"] == "Neutral"
    assert res["weight"] == 0

def test_thai_holistic_nlp_analysis():
    full_text = (
        "ธนาคารกสิกรไทย (KBank) แจ้งเตือนความปลอดภัย\n"
        "ระงับบัญชีของคุณชั่วคราว เนื่องจากตรวจพบความพยายามเข้าสู่ระบบที่น่าสงสัย\n"
        "กรุณาคลิกลิงก์เพื่อยืนยันตัวตนภายใน 24 ชั่วโมง มิฉะนั้นบัญชีของท่านจะถูกปิดถาวร\n"
        "http://kbank-verify-security.cc"
    )
    analysis = analyze_text_semantics(full_text, [])
    assert analysis["is_phishing_text"] is True
    assert analysis["text_phishing_score"] >= 60
    assert "th" in analysis["detected_languages"]
    assert analysis["phishing_sentences_count"] >= 2
    assert analysis["has_urgency"] is True
    assert analysis["has_credential_request"] is True

def test_spanish_and_french_classification():
    spanish = "¡Urgente! Su cuenta bancaria ha sido suspendida. Verifique aquí inmediatamente."
    res_es = classify_sentence(spanish)
    assert res_es["is_phishing_cue"] is True
    assert res_es["threat_level"] in ("HIGH", "CRITICAL")

    french = "Compte bancaire suspendu. Cliquez ici immédiatement pour confirmer votre identité."
    res_fr = classify_sentence(french)
    assert res_fr["is_phishing_cue"] is True
    assert res_fr["threat_level"] in ("HIGH", "CRITICAL")

def test_thai_ocr_image_extraction():
    img = Image.new("RGB", (700, 200), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/leelawad.ttf", 26)
    except OSError:
        pytest.skip("needs the Windows font Leelawadee to draw Thai text")

    draw.text((30, 40), "ระงับบัญชีของคุณชั่วคราว ยืนยันตัวตน", fill=(0, 0, 0), font=font)
    draw.text((30, 100), "http://kbank-verify-security.cc", fill=(0, 0, 255), font=font)

    ocr_res = extract_text_from_image(img)
    assert ocr_res["word_count"] > 0
    assert "kbank-verify-security.cc" in ocr_res["raw_text"]
    assert "th" in ocr_res["detected_languages"]

def test_supported_language_analysis():
    th_info = analyze_languages("ระงับบัญชีของคุณชั่วคราว กรุณายืนยันตัวตน")
    assert th_info["is_language_supported"] is True
    assert "th" in th_info["detected_languages"]
    assert th_info["language_warning"] is None

    en_info = analyze_languages("Your account has been suspended. Please verify your details.")
    assert en_info["is_language_supported"] is True
    assert "en" in en_info["detected_languages"]
    assert en_info["language_warning"] is None

def test_unsupported_language_detection():
    # Russian Cyrillic
    ru_text = "Срочно подтвердите ваш пароль или аккаунт будет заблокирован"
    ru_info = analyze_languages(ru_text)
    assert ru_info["is_language_supported"] is False
    assert any("Russian" in lang for lang in ru_info["unsupported_languages"])
    assert ru_info["language_warning"] is not None
    assert "Tellbait currently supports" in ru_info["language_warning"]

    # Korean Hangul
    ko_text = "긴급: 귀하의 계정이 정지되었습니다. 비밀번호를 재설정하십시오."
    ko_info = analyze_languages(ko_text)
    assert ko_info["is_language_supported"] is False
    assert any("Korean" in lang for lang in ko_info["unsupported_languages"])
    assert ko_info["language_warning"] is not None

def test_unsupported_language_risk_indicator():
    # Holistic NLP analysis with unsupported language
    ru_text = "Срочно подтвердите ваш пароль или аккаунт будет заблокирован"
    nlp_res = analyze_text_semantics(ru_text, [])
    assert nlp_res["is_language_supported"] is False
    assert nlp_res["language_warning"] is not None

    risk_res = calculate_scam_risk(
        cv_objects=[],
        brand_integrity={"is_authentic_match": False},
        url_results=[],
        nlp_results=nlp_res,
        qr_detections=[]
    )
    assert risk_res["is_language_supported"] is False
    unsupp_indicators = [ind for ind in risk_res["indicators"] if ind["code"] == "IND_UNSUPPORTED_LANGUAGE"]
    assert len(unsupp_indicators) == 1
    assert "Unsupported Language Advisory" in unsupp_indicators[0]["title"]
    assert "Tellbait currently supports" in unsupp_indicators[0]["explanation"]
