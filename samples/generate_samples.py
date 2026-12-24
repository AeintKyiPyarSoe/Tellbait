"""
Generates realistic synthetic screenshot samples for demonstration and automated testing.
Produces:
1. Fake PayPal Phishing Email
2. Fake Netflix Suspension SMS
3. Delivery On Hold Quishing (QR Phishing)
4. Legitimate Google Security Notification
"""

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import qrcode
from backend.config import settings

def get_font(size: int):
    try:
        # Standard Windows fonts
        return ImageFont.truetype("arial.ttf", size)
    except Exception:
        try:
            return ImageFont.truetype("segoeui.ttf", size)
        except Exception:
            return ImageFont.load_default()

def create_sample_paypal_phish(out_path: Path):
    """Generates a high-fidelity fake PayPal phishing email screenshot."""
    w, h = 800, 700
    img = Image.new("RGB", (w, h), color="#F4F6F9")
    draw = ImageDraw.Draw(img)
    
    font_brand = get_font(36)
    font_title = get_font(24)
    font_body = get_font(18)
    font_bold = get_font(18)
    font_btn = get_font(20)

    # Card background
    draw.rectangle([50, 40, 750, 660], fill="#FFFFFF", outline="#E2E8F0", width=2)

    # Top Brand Header
    draw.rectangle([50, 40, 750, 110], fill="#003087")
    draw.text((80, 52), "PayPal", fill="#0079C1", font=font_brand)
    draw.text((195, 52), "Security Alert", fill="#FFFFFF", font=font_brand)

    # Warning Strip
    draw.rectangle([80, 130, 720, 180], fill="#FEF2F2", outline="#F87171", width=1)
    draw.text((100, 142), "URGENT: Your account has been temporarily LOCKED", fill="#DC2626", font=font_title)

    # Body Content
    draw.text((80, 205), "Dear Customer,", fill="#1E293B", font=font_bold)
    body_text = (
        "We detected unusual sign-in activity on your account from an unrecognized device.\n\n"
        "To protect your balance, your account has been temporarily restricted.\n"
        "You must verify your identity immediately within 24 hours, or your account\n"
        "will be permanently suspended.\n\n"
        "Click the link below to verify your login credentials:"
    )
    draw.text((80, 240), body_text, fill="#334155", font=font_body)

    # Fake URL Link
    fake_url = "https://secure-paypal-login.xyz/verify-account"
    draw.text((80, 390), fake_url, fill="#2563EB", font=font_bold)

    # Login Form Simulation
    draw.text((80, 435), "Email Address:", fill="#475569", font=font_body)
    draw.rectangle([80, 465, 500, 505], fill="#F8FAFC", outline="#94A3B8", width=1)
    draw.text((95, 475), "user@example.com", fill="#64748B", font=font_body)

    draw.text((80, 520), "Password:", fill="#475569", font=font_body)
    draw.rectangle([80, 550, 500, 590], fill="#F8FAFC", outline="#94A3B8", width=1)
    draw.text((95, 560), "••••••••••••", fill="#64748B", font=font_body)

    # Action Button
    draw.rectangle([80, 605, 340, 645], fill="#0070BA", outline="#003087", width=1)
    draw.text((115, 615), "Verify Account Now", fill="#FFFFFF", font=font_btn)

    img.save(out_path)

def create_sample_netflix_sms(out_path: Path):
    """Generates a fake Netflix account expiration SMS screenshot."""
    w, h = 600, 650
    img = Image.new("RGB", (w, h), color="#0F172A")
    draw = ImageDraw.Draw(img)

    font_header = get_font(20)
    font_sender = get_font(18)
    font_sms = get_font(17)

    # Mobile Chat Top Bar
    draw.rectangle([0, 0, w, 80], fill="#1E293B")
    draw.text((30, 28), "← Messages", fill="#94A3B8", font=font_header)
    draw.text((230, 28), "Netflix Support", fill="#FFFFFF", font=font_header)

    # Date badge
    draw.text((250, 110), "Today 10:45 AM", fill="#64748B", font=get_font(14))

    # SMS Bubble
    draw.rectangle([40, 150, 560, 420], fill="#334155")
    sms_content = (
        "NETFLIX ALERT:\n\n"
        "Your monthly payment could not be processed.\n"
        "Your subscription has expired and will be cancelled\n"
        "within 12 hours unless you update your payment method.\n\n"
        "Update payment immediately to restore access:\n"
        "https://netflix-payment-update.xyz\n\n"
        "Thank you, Netflix Billing Team."
    )
    draw.text((65, 175), sms_content, fill="#F8FAFC", font=font_sms)

    img.save(out_path)

def create_sample_delivery_quish(out_path: Path):
    """Generates a postal parcel delivery on hold notice with a malicious QR code."""
    w, h = 750, 800
    img = Image.new("RGB", (w, h), color="#FFFFFF")
    draw = ImageDraw.Draw(img)

    font_brand = get_font(30)
    font_title = get_font(22)
    font_body = get_font(17)
    font_bold = get_font(18)

    # Yellow Courier Header
    draw.rectangle([0, 0, w, 110], fill="#FFCC00")
    draw.text((50, 35), "DHL Express Postal Service", fill="#D40511", font=font_brand)

    # Notice Title
    draw.text((50, 140), "NOTICE: Parcel Delivery Pending Customs Clearance", fill="#1E293B", font=font_title)
    draw.rectangle([50, 180, 700, 182], fill="#CBD5E1")

    # Body
    text = (
        "Tracking Number: #US-8891-90412-DHL\n\n"
        "Your international package is currently ON HOLD at the local depot due to an\n"
        "unpaid customs import processing fee of $2.50 USD.\n\n"
        "Action Required:\n"
        "You must pay the fee within 24 hours to schedule redelivery, or the parcel will\n"
        "be returned to the overseas sender.\n\n"
        "Scan the QR code below using your mobile phone camera to pay immediately:"
    )
    draw.text((50, 205), text, fill="#334155", font=font_body)

    # Generate QR code targeting fake site
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data("https://secure-bank-verification.xyz/pay-customs-fee")
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="black", back_color="white")
    qr_pil = qr_img.convert("RGB")
    
    # Paste QR code onto image
    qr_pos = (260, 450)
    img.paste(qr_pil, qr_pos)

    draw.text((220, 710), "Scan QR code to verify & pay $2.50", fill="#D40511", font=font_bold)

    img.save(out_path)

def create_sample_google_clean(out_path: Path):
    """Generates an authentic, legitimate Google security notice."""
    w, h = 750, 620
    img = Image.new("RGB", (w, h), color="#FFFFFF")
    draw = ImageDraw.Draw(img)

    font_brand = get_font(32)
    font_title = get_font(22)
    font_body = get_font(17)
    font_bold = get_font(17)

    # Clean Google Header
    draw.text((60, 45), "Google", fill="#4285F4", font=font_brand)
    draw.rectangle([60, 105, 690, 107], fill="#E2E8F0")

    # Title
    draw.text((60, 130), "Security alert: New sign-in on Windows", fill="#202124", font=font_title)

    # Content
    content = (
        "Hi John,\n\n"
        "Your Google Account was just signed in to from a new Windows device.\n\n"
        "Device: Chrome on Windows 11\n"
        "Location: Bangkok, Thailand\n"
        "Time: Today, 11:20 AM\n\n"
        "If this was you, you don't need to take any action.\n\n"
        "If you did not sign in, please check your activity and secure your account at:\n"
        "https://accounts.google.com/ManageAccount\n\n"
        "You can also check security recommendations directly in your Google Account."
    )
    draw.text((60, 185), content, fill="#3C4043", font=font_body)

    # Button
    draw.rectangle([60, 520, 270, 565], fill="#1A73E8")
    draw.text((85, 532), "Check activity", fill="#FFFFFF", font=font_bold)

    img.save(out_path)

def create_sample_thai_kbank_phish(out_path: Path):
    """Generates a realistic fake KBank phishing screenshot in Thai."""
    w, h = 800, 720
    img = Image.new("RGB", (w, h), color="#F4F6F9")
    draw = ImageDraw.Draw(img)

    def get_thai_font(size: int):
        for fname in ["leelawad.ttf", "tahoma.ttf", "arial.ttf"]:
            try:
                return ImageFont.truetype(fname, size)
            except Exception:
                pass
        return ImageFont.load_default()

    font_header = get_thai_font(28)
    font_alert = get_thai_font(22)
    font_body = get_thai_font(18)
    font_bold = get_thai_font(18)
    font_btn = get_thai_font(20)

    # Main Card
    draw.rectangle([50, 40, 750, 680], fill="#FFFFFF", outline="#E2E8F0", width=2)

    # KBank Green Header
    draw.rectangle([50, 40, 750, 115], fill="#138F2D")
    draw.text((80, 58), "ธนาคารกสิกรไทย (KBank) แจ้งเตือนความปลอดภัย", fill="#FFFFFF", font=font_header)

    # Threat Warning Banner
    draw.rectangle([80, 135, 720, 190], fill="#FEF2F2", outline="#F87171", width=1)
    draw.text((100, 148), "⚠️ แจ้งเตือนด่วน: ระงับบัญชีของคุณชั่วคราว", fill="#DC2626", font=font_alert)

    # Body Content
    draw.text((80, 210), "เรียน ลูกค้าธนาคารกสิกรไทย,", fill="#1E293B", font=font_bold)
    body_text = (
        "เนื่องจากตรวจพบความพยายามเข้าสู่ระบบที่น่าสงสัยจากอุปกรณ์ที่ไม่รู้จัก\n\n"
        "เพื่อความปลอดภัยของเงินในบัญชี บัญชีของท่านถูกจำกัดการทำธุรกรรมชั่วคราว\n"
        "กรุณายืนยันตัวตนและอัปเดตข้อมูลบัญชีภายใน 24 ชั่วโมง\n"
        "มิฉะนั้นบัญชีของท่านจะถูกปิดและระงับการใช้งานถาวร\n\n"
        "คลิกลิงก์ด้านล่างเพื่อยืนยันตัวตน:"
    )
    draw.text((80, 245), body_text, fill="#334155", font=font_body)

    # Deceptive Link
    fake_url = "https://kbank-verify-security.cc/login"
    draw.text((80, 415), fake_url, fill="#2563EB", font=font_bold)

    # Form Fields
    draw.text((80, 455), "เลขที่บัญชี / หมายเลขโทรศัพท์:", fill="#475569", font=font_body)
    draw.rectangle([80, 485, 520, 525], fill="#F8FAFC", outline="#94A3B8", width=1)
    draw.text((95, 495), "081-234-5678", fill="#64748B", font=font_body)

    draw.text((80, 540), "รหัสผ่าน / PIN บัญชี:", fill="#475569", font=font_body)
    draw.rectangle([80, 570, 520, 610], fill="#F8FAFC", outline="#94A3B8", width=1)
    draw.text((95, 580), "••••••", fill="#64748B", font=font_body)

    # Submit Button
    draw.rectangle([80, 625, 340, 665], fill="#138F2D")
    draw.text((120, 633), "ยืนยันตัวตนทันที", fill="#FFFFFF", font=font_btn)

    img.save(out_path)

def create_sample_thai_post_smishing(out_path: Path):
    """Generates a realistic fake Thailand Post SMS smishing screenshot."""
    w, h = 600, 650
    img = Image.new("RGB", (w, h), color="#0F172A")
    draw = ImageDraw.Draw(img)

    def get_thai_font(size: int):
        for fname in ["leelawad.ttf", "tahoma.ttf", "arial.ttf"]:
            try:
                return ImageFont.truetype(fname, size)
            except Exception:
                pass
        return ImageFont.load_default()

    font_header = get_thai_font(20)
    font_sms = get_thai_font(17)

    # Header Bar
    draw.rectangle([0, 0, w, 80], fill="#1E293B")
    draw.text((30, 28), "← ข้อความ", fill="#94A3B8", font=font_header)
    draw.text((220, 28), "ไปรษณีย์ไทย (THPost)", fill="#FFFFFF", font=font_header)

    draw.text((250, 110), "วันนี้ 11:15 น.", fill="#64748B", font=get_thai_font(14))

    # SMS Bubble
    draw.rectangle([40, 150, 560, 440], fill="#334155")
    sms_content = (
        "[ไปรษณีย์ไทย แจ้งเตือนด่วน]\n\n"
        "พัสดุของคุณตกค้าง ไม่สามารถจัดส่งได้\n"
        "เนื่องจากข้อมูลที่อยู่ไม่ถูกต้อง\n"
        "และมียอดค้างชำระค่าธรรมเนียมจัดส่ง 35 บาท\n\n"
        "กรุณายืนยันที่อยู่และชำระค่าบริการผ่านลิงก์:\n"
        "http://thailandpost-track-fee.top\n\n"
        "โปรดดำเนินการภายในวันนี้ ก่อนพัสดุตีกลับ"
    )
    draw.text((60, 170), sms_content, fill="#F8FAFC", font=font_sms)

    img.save(out_path)

def generate_all_samples():
    """Generates all synthetic screenshot samples into settings.SAMPLES_DIR."""
    settings.SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    
    samples = [
        ("sample_paypal_phish.png", create_sample_paypal_phish),
        ("sample_netflix_sms.png", create_sample_netflix_sms),
        ("sample_delivery_quish.png", create_sample_delivery_quish),
        ("sample_google_clean.png", create_sample_google_clean),
        ("sample_thai_kbank_phish.png", create_sample_thai_kbank_phish),
        ("sample_thai_post_smishing.png", create_sample_thai_post_smishing)
    ]
    
    for filename, generator_fn in samples:
        out_path = settings.SAMPLES_DIR / filename
        if not out_path.exists():
            try:
                generator_fn(out_path)
                print(f"Generated sample: {out_path.name}")
            except Exception as e:
                print(f"Notice: skipped generating {filename}: {e}")


if __name__ == "__main__":
    generate_all_samples()
