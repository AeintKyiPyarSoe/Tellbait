"""
Checks learned from e-mail spam: made-up sender addresses, self-declared "Trusted Senders", fake cloud-storage
notices. Every name, address and message here is invented.
"""

import time

import pytest
from PIL import Image, ImageDraw, ImageFont

from backend.services.domain_endings import REAL_DOMAIN_ENDINGS
from backend.services.nlp_analyzer import classify_sentence
from backend.services.ocr_engine import extract_text_from_image
from backend.services.remediation_engine import generate_remediation_plan
from backend.services.sender_checks import check_sender, has_impossible_ending, plain_letters, read_mail_parties, recipient_addresses
from backend.services.storage_lures import storage_cues, storage_lure_weight
from tests.test_detection_accuracy import assess


def codes(text):
    return {i["code"] for i in assess(text)[0]["indicators"]}


def test_list_of_domain_endings_is_complete():
    assert len(REAL_DOMAIN_ENDINGS) > 1400
    assert {"com", "th", "google", "xyz", "museum", "xn--o3cw4h"} <= REAL_DOMAIN_ENDINGS


@pytest.mark.parametrize("domain", ["qzkvt.bdb", "mail.cloud-help.qqz", "a.b.zzzz"])
def test_made_up_domain_endings_are_recognised(domain):
    assert has_impossible_ending(domain)


@pytest.mark.parametrize("domain", [
    "example.com", "shop.co.th", "team.travel", "server.local", "host.internal",  # real or private
    "example.corn", "example.c0m", "example.con", "shop.coth",  # probably misread on a screenshot
    "2x.png", "4.17.21",  # not addresses at all
])
def test_real_private_and_misread_endings_are_not_called_made_up(domain):
    assert not has_impossible_ending(domain)


@pytest.mark.parametrize("text,code", [
    ("From: Alex Morgan <alert-12@qzkvt.bdb>", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("From\nAlex Morgan\nalert@qzkvt.bdb", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("Cloud Storage\nalert-604-118275@qzkvt.bdb\nto me", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("From: Alex <alert-604-118275@\nqzkvt.bdb>", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("From\nAlex • alert-604-118275@qzkvt\n.bdb\nSent by Trusted Sender • alex@example\n.com", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("From\nAlex • alert-604-118275@qzkvt\n.bdb\nSent by Trusted Sender • alex@example\n.com", "IND_SELF_DECLARED_TRUST"),
    ("From\nalexmorgan • alert-604-118275@qzkvt\n.bdb\nSent by Trusted Sender • alexmorgan@example\n.com", "IND_OWN_NAME_AS_SENDER"),
    ("จาก: คลาวด์ <alert@qzkvt.bdb>", "IND_IMPOSSIBLE_SENDER_ADDRESS"),
    ("From: Help <alert-604-118275@example.net>", "IND_RANDOM_SENDER_NUMBERS"),
    ("Sent by: Trusted Sender <alex@example.com>", "IND_SELF_DECLARED_TRUST"),
    ("Verified Sender <alex@example.com>", "IND_SELF_DECLARED_TRUST"),
    ("From: service@paypal.com <x@mailer-out.com>", "IND_ADDRESS_AS_SENDER_NAME"),
    ("From: Alex Morgan <promo@example.net>\nTo: alex.morgan@example.com", "IND_OWN_NAME_AS_SENDER"),
    ("From: Shop <a@example.net>\nSent by: b@example.org", "IND_SENDER_MISMATCH"),
    ("Dear alex.morgan@example.com,\nplease read this", "IND_GREETING_BY_ADDRESS"),
    ("Payment_Declined\nYour last payment", "IND_NOTICE_AS_SENDER_NAME"),
    ("Why is this message in spam?", "IND_MAIL_APP_WARNING"),
])
def test_each_sender_trick_is_reported(text, code):
    assert code in codes(text)


@pytest.mark.parametrize("text", [
    "From: Nina Park <nina@example.com>\nTo: alex.morgan@example.com\nMinutes attached",
    "From: Alex Morgan <alex.morgan@example.org>\nTo: alex.morgan@example.com\nNote to self",
    "From: Shop <news@example.com>\nSent by: mail.example.com",
    "From the kitchen: lunch is at 12. To cancel, write to lunch@example.com",
    "Add trusted senders to your safe list. A verified sender shows a badge.",
    "This message is from a trusted sender.",
    "Icons: logo@2x.png and banner@3x.webp are attached",
    "admin@server01.local please restart the printer",
    "From: 'nina@example.com' via Team <team@example.org>",
    "Write to nina.park@example.corn or info@shop.coth",
    "The function payment_failed is called twice",
])
def test_ordinary_sender_details_are_not_reported(text):
    assert check_sender(text) == []


def test_mail_parties_are_read_in_the_styles_of_common_mail_apps():
    wanted = [("from", "Nina Park", "nina@example.com"), ("to", "", "alex@example.com")]
    for text in [
        "From: Nina Park <nina@example.com>\nTo: alex@example.com",
        "From\nNina Park <nina@example.com>\nTo\nalex@example.com",
        "From  Nina Park • nina@example.com\nTo  alex@example.com",
        "Nina Park <nina@example.com>\nTo: alex@example.com",
    ]:
        assert [(p.role, p.name, p.address) for p in read_mail_parties(text)] == wanted, text


def test_address_split_over_two_lines_is_not_called_made_up():
    assert check_sender("From: Nina <nina@mail.exam\nple.com>") == []
    assert check_sender("From: Nina <nina@mail.example.com>\nSpam") == []
    assert check_sender("From\nNina Park • nina@example\n.com\nTo\nalex@example\n.co.th") == []


def test_the_readers_own_address_is_not_taken_for_the_sender():
    """A real notice shown with 'To: ...@gmail.com' was called a fake notice from a free e-mail address."""
    for text in [
        "From: Netflix <info@account.netflix.com>\nTo: me@gmail.com\nYour plan was updated.",
        "Netflix: your plan renews on 4 May.\nThis email was sent to me@gmail.com",
        "Hi me@yahoo.com, your PayPal receipt is ready in the app.",
    ]:
        assert recipient_addresses(text)
        assert "IND_BRAND_IMPERSONATION" not in codes(text), text
    assert "IND_BRAND_IMPERSONATION" in codes("PayPal <pay@gmail.com>\nYour account is limited")


def test_brand_name_with_the_address_of_another_company():
    risk, _, brand, _ = assess("From: PayPal Security <notice@garden-tools-shop.com>\nWe noticed a problem.")
    assert brand["sender_domain_mismatch"] == "garden-tools-shop.com"
    assert any("garden-tools-shop.com" in i["explanation"] for i in risk["indicators"])
    for text in ["Facebook <notification@facebookmail.com>\nHi", "Apple Pie Shop <hello@applepieshop.com>\nHi", "Amazon <order@amazon.co.jp>\nHi"]:
        assert assess(text)[2]["is_impersonation"] is False, text


@pytest.mark.parametrize("text,cue", [
    ("Your Photos & Videos Are at Risk of\nPermanent Deletion", "data_loss"),
    ("We couldnt renew your plan", "renewal_failed"),
    ("Storage used 49.2 GB / 50 GB", "storage_full"),
    ("Storage used 980 MB of 1 GB", "storage_full"),
    ("Review Billing & Update", "billing_review"),
    ("© 2026 Cloud Storage. All rights reserved", "nameless_provider"),
    ("49 GB / 50 GB\nSubscription plan 250 GB", "contradicting_sizes"),
    ("Su almacenamiento está lleno", "storage_full"),
    ("Vos photos seront définitivement supprimées", "data_loss"),
    ("Ihr Speicherplatz ist voll", "storage_full"),
    ("照片将被永久删除", "data_loss"),
])
def test_parts_of_a_fake_storage_notice(text, cue):
    assert cue in storage_cues(text)


def test_order_confirmation_from_nobody():
    """As read from a screenshot: the copyright sign is lost and the table is out of order."""
    text = ("DETAILS OF THE ORDER\nSubscription plan\n250 GB\nExpiration date\nSee account\n"
            "You are receiving this email regarding your subscription.\n) 2026 Cloud Storage. All rights reserved.")
    risk, *_ = assess(text)
    assert risk["severity_tier"] == "MEDIUM"
    assert {"IND_NAMELESS_COMPANY", "IND_VAGUE_ORDER_DETAILS"} <= {i["code"] for i in risk["indicators"]}
    for genuine in ["© 2026 Google LLC. All rights reserved.", "In 2026 cloud storage became cheaper.", "Expiration date: 4 May 2026"]:
        assert assess(genuine)[0]["composite_risk_score"] == 0, genuine


@pytest.mark.parametrize("word", ["P\U0001d5eeym\U0001d5f2nt", "P\u0430yment", "Acc\u043eunt"])
def test_disguised_letters_are_reported_and_read(word):
    risk, *_ = assess(f"{word} declined. Update your payment details now.")
    assert "IND_DISGUISED_LETTERS" in {i["code"] for i in risk["indicators"]}
    assert word not in plain_letters(word) and plain_letters(word) in ("Payment", "Account")


@pytest.mark.parametrize("text", [
    "\U0001d5e6\U0001d5ee\U0001d5f9\U0001d5f2 today in our shop", "Привет, как дела?", "Καλημέρα from Athens", "ＳＡＬＥ 20%", "Crème brûlée café",
    "สวัสดี hello", "日本語とEnglish",
])
def test_decoration_and_other_alphabets_are_not_disguise(text):
    assert "IND_DISGUISED_LETTERS" not in codes(text)


def test_look_alike_letters_in_a_link_are_not_repaired():
    assert plain_letters("Sign in at https://www.p\u0430ypal.com/signin") == "Sign in at https://www.p\u0430ypal.com/signin"


def test_one_part_of_a_storage_notice_alone_weighs_little():
    assert storage_lure_weight(set()) == 0
    assert storage_lure_weight({"billing_review", "nameless_provider"}) == 0
    assert storage_lure_weight({"storage_full"}) == 10
    assert "storage_full" not in storage_cues("Storage used 12 GB of 50 GB")
    assert not storage_cues("I deleted the photos because my phone was slow.")
    # What a genuine service writes after a failed payment deserves caution, not an alarm
    risk, *_ = assess("iCloud+ could not be renewed: we were unable to process your payment. Update your payment details in Settings.")
    assert risk["severity_tier"] in ("LOW", "MEDIUM")


def test_storage_scam_gets_its_own_category_line_and_advice():
    text = "Your storage is full.\nYour photos will be deleted.\nReview billing now"
    risk, _, brand, nlp = assess(text)
    assert "Cloud Storage" in risk["primary_category"]
    assert classify_sentence("Your photos will be permanently deleted")["code"] == "STORAGE"
    assert classify_sentence("From: Alex <alert@qzkvt.bdb>")["code"] == "SENDER"
    actions = [a["action_type"] for a in generate_remediation_plan(risk, brand, nlp["detected_languages"])]
    assert "CHECK_STORAGE_YOURSELF" in actions


@pytest.mark.parametrize("link", [
    "https://www.google.co.th", "https://www.amazon.co.jp/orders", "https://shopee.sg/order", "https://youtu.be/abc", "https://aka.ms/abc",
])
def test_genuine_country_sites_and_short_addresses_of_brands(link):
    risk, *_ = assess(f"Google, Amazon, Shopee, Microsoft: see {link}")
    assert risk["composite_risk_score"] == 0


@pytest.mark.parametrize("text,is_request", [
    ("Never share your OTP with anyone.", False),
    ("We will never ask you to share your verification code.", False),
    ("Do not enter your password on other sites.", False),
    ("ธนาคารไม่มีนโยบายขอรหัส OTP", False),
    ("Never share your OTP with friends. Tell us the OTP code now.", True),
    ("Don't tell anyone. Send me the OTP code now.", True),
    ("ห้ามบอกใคร กรุณาแจ้งรหัส OTP", True),
])
def test_advice_against_sharing_a_code_is_not_a_request_for_it(text, is_request):
    assert bool(codes(text) & {"IND_OTP_SHARING_REQUEST", "IND_CREDENTIAL_FORM"}) is is_request


def test_cancelling_an_appointment_is_not_a_fake_invoice():
    assert "IND_INVOICE_PHONE_TRAP" not in codes("Yoga class at 6pm. To cancel, call 02-123-4567.")
    assert "IND_INVOICE_PHONE_TRAP" in codes("Your order of $499.99 has been placed. To cancel, call +1 (808) 555-0142")
    assert "IND_INVOICE_PHONE_TRAP" in codes("To cancel the charge call support now at +1 (808) 555-0142")


@pytest.mark.parametrize("text", [
    "Dear customer your mailbox quota exceeded validate your account http://mail-quota.top",
    "You have (1) package waiting. Pay $1.99 shipping. http://pkg-hold.click",
    "Giveaway: send 0.1 BTC get 0.2 BTC back",
    "Hi, I'm Lisa from HR. We offer remote job 3000 baht per day, add my WhatsApp",
    "Your computer is infected with 5 viruses! Call Microsoft Support +1 (808) 555-0142 immediately",
    "Suspicious order of a phone for $1,299. If this was not you call +1 (808) 555-0142",
])
def test_scams_that_an_audit_found_to_be_rated_too_low(text):
    assert assess(text)[0]["severity_tier"] in ("HIGH", "CRITICAL")


@pytest.mark.parametrize("text", [
    "Please find attached our invoice #2201 for January. Payment within 30 days to the account on file.",
    "Researchers found a new virus alert trick. Read more at https://www.bbc.com/news",
    "My laptop was infected last year, so now I keep backups.",
    "Waiter job in Bangkok, apply at the front desk.",
])
def test_ordinary_messages_that_an_audit_found_to_be_rated_too_high(text):
    assert assess(text)[0]["severity_tier"] == "LOW"


def test_screenshot_of_a_fake_storage_email():
    image = Image.new("RGB", (900, 620), "white")
    draw = ImageDraw.Draw(image)
    for row, line in enumerate([
        "Your Photos & Videos Are at Risk of Permanent Deletion!", "From: Alex Morgan <alert-604-118275@qzkvt.bdb>",
        "Sent by: Trusted Sender <alex.morgan@example.com>", "We couldn't renew your cloud storage subscription",
        "Storage used 49.2 GB / 50 GB", "Review Billing & Update",
    ]):
        draw.text((40, 40 + row * 90), line, fill="black", font=ImageFont.load_default(size=28))
    risk, *_ = assess(extract_text_from_image(image)["raw_text"])
    assert risk["severity_tier"] == "CRITICAL"
    assert {"IND_IMPOSSIBLE_SENDER_ADDRESS", "IND_SELF_DECLARED_TRUST", "IND_STORAGE_RENEWAL_LURE"} <= {i["code"] for i in risk["indicators"]}


@pytest.mark.parametrize("text", ["from \n" * 8000, "a@b.c " * 8000, "@a\n" * 16000, "photos at\n" * 4900, "never ever please " * 2700, "a" * 49000 + "@"],
                         ids=["from", "addresses", "line-ends", "photos", "never", "one-word"])
def test_sender_and_storage_checks_stay_fast_on_hostile_text(text):
    start = time.perf_counter()
    check_sender(text)
    storage_cues(text)
    assert time.perf_counter() - start < 2
