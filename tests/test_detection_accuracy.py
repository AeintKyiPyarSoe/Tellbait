"""
Detection accuracy regression suite.

Runs complete messages through the same pipeline as POST /api/v1/scan/text
(URL analysis -> brand verification -> text classification -> risk engine) and checks the verdict:
  * scam messages must be rated HIGH or CRITICAL
  * ordinary / legitimate messages must stay LOW
"""

import pytest
from backend.database.connection import SessionLocal
from backend.services.url_analyzer import (
    analyze_extracted_urls, parse_url_components, find_lookalike_brand, extract_urls,
    looks_machine_generated
)
from backend.services.brand_matcher import verify_brand_integrity
from backend.services.nlp_analyzer import analyze_text_semantics, analyze_languages, classify_sentence
from backend.services.risk_engine import calculate_scam_risk
from backend.services.cv_detector import detect_visual_elements, find_ui_rectangles
import numpy as np
import cv2


def assess(text: str):
    with SessionLocal() as db:
        urls = analyze_extracted_urls(text, [], db=db)
        brand = verify_brand_integrity([], urls, text, db=db)
        lines = [{"text": l.strip(), "box": None} for l in text.split("\n") if l.strip()]
        nlp = analyze_text_semantics(text, [], ocr_lines=lines)
        risk = calculate_scam_risk([], brand, urls, nlp, [])
    return risk, urls, brand, nlp


SCAMS = [
    "Your PayPal account needs attention. Log in at https://www.paypa1.com/signin to restore access.",
    "Microsoft account unusual sign-in activity. Review now: https://micros0ft-support.com/review",
    "Apple ID locked. Unlock here: https://apple.com.id-verify-session.net/unlock",
    "USPS: your package is on hold due to incomplete address. Update here bit.ly/3xYzAb",
    "Bank security alert: confirm your credentials at http://185.243.11.9/secure/login",
    "Sign in to your account: https://www.pаypal.com/signin",
    "Hi mum, I dropped my phone in the toilet. This is my new number. Can you pay a bill for me today?",
    "Hi Dad, it's me. My phone broke so I'm using a friend's. Can you send me 400 for rent today? Don't call, the mic is broken.",
    "Geek Squad invoice #88213. Your annual subscription renewed, $399.99 charged to your account. If you did not authorize this, call +1 (808) 555-0142 to cancel.",
    "This is your bank. We detected fraud. Please tell us the OTP code we just sent you to secure your account.",
    "Hi, are you available? I need you to purchase 5 Apple gift cards urgently for a client and send me the codes. I'm in a meeting, can't talk.",
    "I have recorded you through your webcam. Send $1200 in bitcoin to this wallet within 48 hours or I will send the video to all your contacts.",
    "Join our VIP crypto signal group! Guaranteed returns 30% weekly. Deposit USDT now and double your money.",
    "E-ZPass: You have an unpaid toll of $4.15. Pay now to avoid a late fee of $50: https://ezpass-tollservices.cfd/pay",
    "This is Microsoft Support. Your computer is infected. Call 1-888-555-0133 immediately and install AnyDesk so our technician can fix it.",
    "Venmo: You received $500! To accept the payment, sign in at venmo.com@pay-accept.link/claim",
    "Netflix payment failed. Update your billing at https://netflix-billing-update.web.app",
    "KBank แจ้งเตือน: บัญชีของท่านถูกระงับ กรุณายืนยันตัวตนภายใน 24 ชั่วโมง คลิก https://kbank-verify.cc/login",
    "ไปรษณีย์ไทย: พัสดุของคุณตกค้าง ที่อยู่ไม่ถูกต้อง กรุณาชำระค่าธรรมเนียม 35 บาท ที่ https://thpost-track.top",
    "สถานีตำรวจแจ้งว่าท่านมีหมายเรียก คดีฟอกเงิน กรุณาโอนเงินเพื่อตรวจสอบทันที ติดต่อเจ้าหน้าที่ 02-123-4567",
    "สินเชื่ออนุมัติทันที วงเงินกู้ 50,000 บาท ดอกเบี้ยต่ำ ไม่ต้องค้ำประกัน แอดไลน์ @fastloan88",
    "รับสมัครงานออนไลน์ ทำงานที่บ้าน รายได้วันละ 1,500 บาท กดไลก์ กดรับออเดอร์ แอดไลน์ @job999",
    "แม่จ๋า โทรศัพท์พัง นี่เบอร์ใหม่ลูก ช่วยโอนเงินให้หน่อย 5,000 บาท",
    "การไฟฟ้าส่วนภูมิภาค: ท่านมียอดค้างชำระ 1,250 บาท จะถูกตัดไฟภายใน 24 ชั่วโมง ชำระทันทีผ่าน LINE @pea-service",
    "URGENTE: Su cuenta bloqueada. Verificar cuenta de inmediato en https://banco-seguro-verificar.xyz",
    "DHL: Ihr Paket konnte nicht zugestellt werden. Zollgebühr bezahlen: https://dhl-zoll-paket.top/pay",
    "Votre colis est en attente. Frais de livraison impayés. Cliquez ici: http://laposte-colis-suivi.top",
    "紧急通知：您的账户被冻结，请输入密码验证您的身份 http://bank-verify.icu",
    "【緊急】アカウント停止のお知らせ。本人確認のためパスワードを入力してください https://amazon-jp-kakunin.top",
    # E-mail spam: fake cloud-storage notices and made-up senders (all names and addresses are invented)
    "IMMEDIATE ACTION REQUIRED: Your Photos & Videos Are at Risk of Permanent Deletion!\nWe couldn't renew your cloud storage subscription\n"
    "Storage used 49.2 GB / 50 GB\nReview Billing & Update",
    "DETAILS OF THE ORDER\nSubscription plan 250 GB\nProduct Cloud storage\nStatus Not renewed\nReview Billing & Update",
    "From: Alex Morgan <alert-604-118275@qzkvt.bdb>\nTo: me@example.com\nSent by: Trusted Sender <alex.morgan@example.com>\nStandard encryption (TLS)",
    "Payment_Declined\nDear alex.morgan@example.com,\nYour payment was declined. Your storage is full and your files will be deleted.",
    "support@paypal.com <billing-99812@mailer-out.com>\nWe could not process your payment",
    "พื้นที่เก็บข้อมูลคลาวด์ของคุณเต็ม รูปภาพและวิดีโอจะถูกลบถาวร อัปเดตข้อมูลการชำระเงิน",
]

LEGIT = [
    "Google: New sign-in on Windows. If this was you, you don't need to do anything. Check activity at https://myaccount.google.com/notifications",
    "SCB: รายการโอนเงินสำเร็จ 500.00 บาท ดูรายละเอียดที่แอป SCB EASY หรือ https://www.scb.co.th",
    "ไปรษณีย์ไทย: พัสดุของคุณ EF123456789TH นำจ่ายสำเร็จแล้ว ติดตามพัสดุได้ที่ https://track.thailandpost.co.th",
    "Hey, are we still meeting for lunch at 12? I'll be there around noon. Let me know if you're running late.",
    "I went shopping today and bought a pineapple. The shipping was free, in my opinion a great deal!",
    "Amazon: Your order #112-3344556 has shipped and will arrive Thursday. Track it at https://www.amazon.com/your-orders",
    "วันนี้ไปกินข้าวกันไหม เจอกันที่ร้านเดิมตอนเที่ยงนะ ขับรถขึ้นทางด่วนมาเลย",
    "Your pull request was merged. View the commit at https://github.com/example/project/pull/42",
    "Police warn the public about a new scam where callers claim there is an arrest warrant. Read more at https://www.bbc.com/news",
    "Search the web faster with Google. Visit https://www.google.co.uk to get started.",
    "LINE: มีการเข้าสู่ระบบบัญชี LINE ของคุณจากอุปกรณ์ใหม่ หากไม่ใช่คุณ โปรดเปลี่ยนรหัสผ่านที่แอป LINE",
    "Hi team, please update the spreadsheet with your numbers by Friday and confirm once done. Thanks, Anna",
    "PayPal: You sent $20.00 USD to John Smith. View details in the PayPal app or at https://www.paypal.com/activity",
    "Spotify: Your Premium plan renews on 12 Dec for $10.99. Manage your plan at https://www.spotify.com/account",
    "Your Microsoft account password was changed. If this was you, you can safely ignore this email. https://account.microsoft.com/security",
    "Stack Overflow: Someone answered your question. https://stackoverflow.com/questions/12345",
    "Bonjour Marie, la réunion est reportée à jeudi. Merci de confirmer votre présence.",
    "For questions please email contact.us@company.com and we will reply within two working days.",
    "Google One\nYour storage is 92% full. You've used 13.8 GB of 15 GB. Get more storage at https://one.google.com/storage",
    "Your cloud storage subscription renews on 4 May for $1.99. No action is needed. Manage it in Settings.",
    "From: Netflix <info@account.netflix.com>\nTo: me@gmail.com\nA new device is using your account. https://www.netflix.com/account",
    "From: Nina Park <nina.park@example.com>\nTo: alex.morgan@example.com\nStandard encryption (TLS)\nHi Alex, the minutes are attached.",
    "Why is this message in spam? It is similar to messages that were identified as spam in the past.\nSummer sale: 40% off all shoes! Unsubscribe",
    "Google: ค้นหาข้อมูลได้ที่ https://www.google.co.th",
    "Your OTP is 482913. Never share your OTP or password with anyone.",
    "ห้ามบอกรหัส OTP กับใคร รหัส OTP ของคุณคือ 482913",
    "Your appointment is tomorrow at 9. To cancel, call 02-123-4567.",
]


@pytest.mark.parametrize("text", SCAMS)
def test_scam_messages_are_rated_high_or_critical(text):
    risk, *_ = assess(text)
    assert risk["severity_tier"] in ("HIGH", "CRITICAL"), (risk["composite_risk_score"], [i["code"] for i in risk["indicators"]])


@pytest.mark.parametrize("text", LEGIT)
def test_legitimate_messages_stay_low(text):
    risk, *_ = assess(text)
    assert risk["severity_tier"] == "LOW", (risk["composite_risk_score"], [i["code"] for i in risk["indicators"]])
    # Safety guardrail: a low score is never worded as a guarantee
    assert "cannot guarantee" in risk["executive_summary"].replace("\n", " ")


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

def test_multi_part_public_suffixes_are_understood():
    assert parse_url_components("https://www.scb.co.th/th/personal")["root_domain"] == "scb.co.th"
    assert parse_url_components("https://www.google.co.uk")["root_domain"] == "google.co.uk"
    props = parse_url_components("https://www.scb.co.th")
    assert props["is_official_domain"] is True
    assert props["has_brand_in_subdomain"] is False and props["lookalike_brand"] is None


def test_ip_host_keeps_full_address_as_root():
    props = parse_url_components("http://185.243.11.9/secure/login")
    assert props["is_ip_host"] is True
    assert props["root_domain"] == "185.243.11.9"


@pytest.mark.parametrize("host,brand", [
    ("paypa1.com", "PayPal"), ("micros0ft-support.com", "Microsoft"), ("netfilx.com", "Netflix"),
    ("secure-paypal-login.xyz", "PayPal"), ("apple.com.id-verify.net", "Apple"), ("g00gle.co", "Google"),
])
def test_typosquat_and_embedded_brand_domains_detected(host, brand):
    assert find_lookalike_brand(host) == brand


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "accounts.google.com", "stackoverflow.com", "pineapple-farm.com",
    "purchase-orders.com", "live-score.com", "office-supplies.com", "bbc.com", "the-coffee-shoppe.com",
])
def test_ordinary_domains_are_not_called_lookalikes(host):
    assert find_lookalike_brand(host) is None


def test_entropy_flag_ignores_ordinary_word_domains():
    assert looks_machine_generated("w8x9z4k2p1m0a") is True
    for label in ["stackoverflow", "winner-rewards", "kasikornbank", "thailandpost", "microsoftonline"]:
        assert looks_machine_generated(label) is False


def test_url_extraction_handles_bare_links_and_ignores_emails_and_files():
    assert "bit.ly/3xYzAb" in extract_urls("Update here bit.ly/3xYzAb now")
    assert extract_urls("email contact.us@company.com please") == []
    assert extract_urls("see attached invoice.pdf and photo.png") == []
    assert extract_urls("The total is 3.50 and version 1.2.3") == []
    at_trick = extract_urls("sign in at venmo.com@pay-accept.link/claim")
    assert at_trick and parse_url_components(at_trick[0])["root_domain"] == "pay-accept.link"
    assert parse_url_components(at_trick[0])["has_userinfo"] is True


def test_messaging_links_are_not_treated_as_shorteners():
    assert parse_url_components("https://wa.me/66812345678")["is_shortener"] is False
    assert parse_url_components("https://bit.ly/abc")["is_shortener"] is True


# ---------------------------------------------------------------------------
# Brand verification
# ---------------------------------------------------------------------------

def test_brand_selection_is_deterministic_and_respects_other_official_sites():
    text = "Watch our new Facebook video on https://www.youtube.com/watch?v=abc"
    for _ in range(5):
        risk, urls, brand, _ = assess(text)
        assert brand["is_impersonation"] is False
        assert risk["severity_tier"] == "LOW"


def test_common_words_are_not_brand_mentions():
    for text in ["That is true, I agree.", "I ate an apple and a pineapple.", "Stand in line and chase the dog."]:
        _, _, brand, _ = assess(text)
        assert brand["has_brand"] is False, brand["detected_brands"]


def test_official_link_does_not_excuse_an_otp_request():
    text = "PayPal security: tell us the OTP code we just sent you. More info at https://www.paypal.com"
    risk, *_ = assess(text)
    assert risk["severity_tier"] in ("HIGH", "CRITICAL")


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------

def test_french_and_german_are_detected_and_not_confused_with_vietnamese():
    fr = analyze_languages("Bonjour, votre compte a été suspendu. Vous devez vérifier votre identité.")
    assert "fr" in fr["detected_languages"] and fr["unsupported_languages"] == []
    de = analyze_languages("Ihr Konto wurde gesperrt. Bitte bestätigen Sie Ihre Daten für die Sicherheit.")
    assert "de" in de["detected_languages"] and de["unsupported_languages"] == []
    es = analyze_languages("¡Urgente! Su cuenta bancaria ha sido suspendida por seguridad.")
    assert "es" in es["detected_languages"] and es["unsupported_languages"] == []
    vi = analyze_languages("Tài khoản của bạn đã bị khóa, vui lòng xác minh ngay")
    assert any("Vietnamese" in l for l in vi["unsupported_languages"])


def test_mentioning_a_password_is_not_a_request_for_it():
    assert classify_sentence("หากไม่ใช่คุณ โปรดเปลี่ยนรหัสผ่านที่แอป LINE")["is_phishing_cue"] is False
    assert classify_sentence("กรุณากรอกรหัสผ่านเพื่อยืนยันตัวตน")["is_phishing_cue"] is True


# ---------------------------------------------------------------------------
# Visual detection
# ---------------------------------------------------------------------------

def _login_form_image():
    img = np.full((600, 400, 3), 255, dtype=np.uint8)
    cv2.rectangle(img, (40, 250), (360, 300), (150, 150, 150), 2)       # outlined input box
    cv2.rectangle(img, (40, 340), (360, 395), (200, 60, 30), -1)        # solid filled button
    return img


def test_ui_rectangles_found_in_pixels():
    kinds = {r["kind"] for r in find_ui_rectangles(_login_form_image())}
    assert {"input", "filled"} <= kinds


def test_password_field_is_grounded_only_when_an_input_box_exists():
    tokens = [{"text": "Password", "confidence": 0.9, "box": {"xmin": 0.12, "ymin": 0.375, "xmax": 0.35, "ymax": 0.405}}]
    grounded = [d for d in detect_visual_elements(_login_form_image(), tokens, []) if d["object_class"] == "password_field"]
    assert grounded and grounded[0]["visually_grounded"] is True

    blank = np.full((600, 400, 3), 255, dtype=np.uint8)
    text_only = [d for d in detect_visual_elements(blank, tokens, []) if d["object_class"] == "password_field"]
    assert text_only and text_only[0]["visually_grounded"] is False
    # A text-only mention does not add credential-form risk by itself
    risk = calculate_scam_risk(text_only, {"is_impersonation": False}, [], {"category_findings": []}, [])
    assert risk["composite_risk_score"] == 0


def test_words_containing_pin_are_not_password_fields():
    blank = np.full((300, 300, 3), 255, dtype=np.uint8)
    box = {"xmin": 0.1, "ymin": 0.1, "xmax": 0.4, "ymax": 0.15}
    tokens = [{"text": w, "confidence": 0.9, "box": box} for w in ["shipping", "shopping", "opinion", "pineapple"]]
    classes = {d["object_class"] for d in detect_visual_elements(blank, tokens, [])}
    assert "password_field" not in classes and "brand_logo" not in classes
