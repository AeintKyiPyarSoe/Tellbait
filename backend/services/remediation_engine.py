"""
Remediation and Educational Guidance Subsystem.
Prescribes context-specific, step-by-step actions and emergency compromise steps.
Implements FR-REC-01 through FR-REC-04 and AC-REC-01 to AC-REC-02.
"""

from typing import List, Dict, Any, Optional

# Scam-specific advice, keyed by risk indicator code: (action_type, English, Thai)
_SPECIFIC_ADVICE = {
    "IND_OTP_SHARING_REQUEST": (
        "NEVER_SHARE_CODES",
        "Never tell anyone a one-time code (OTP), PIN or password. Your bank will never ask for it, even by phone.",
        "ห้ามบอกรหัส OTP, PIN หรือรหัสผ่านกับใครเด็ดขาด ธนาคารจะไม่ขอรหัสเหล่านี้ไม่ว่าทางใด (Never share OTP, PIN or passwords)."
    ),
    "IND_GIFT_CARD_REQUEST": (
        "REFUSE_GIFT_CARDS",
        "Do not buy gift cards or send card codes. Call the person on a number you already know to check the request is real.",
        "ห้ามซื้อบัตรของขวัญหรือส่งรหัสบัตรให้ผู้อื่น โทรหาบุคคลนั้นด้วยเบอร์ที่คุณรู้จักเพื่อตรวจสอบก่อน (Do not buy gift cards; verify by phone)."
    ),
    "IND_FAMILY_IMPERSONATION": (
        "VERIFY_FAMILY_MEMBER",
        "Call your family member on their usual number, or ask a question only they could answer, before sending any money.",
        "โทรหาคนในครอบครัวด้วยเบอร์เดิม หรือถามคำถามที่มีแต่เขาเท่านั้นที่ตอบได้ ก่อนโอนเงินทุกครั้ง (Call their usual number before sending money)."
    ),
    "IND_GOV_AUTHORITY_EXTORTION": (
        "VERIFY_WITH_AUTHORITY",
        "Police and courts never ask you to transfer money to 'verify' or 'clear' an account. Hang up and contact the agency through its official number.",
        "ตำรวจและศาลไม่มีนโยบายให้โอนเงินเพื่อตรวจสอบบัญชี ให้วางสายและติดต่อหน่วยงานผ่านเบอร์ทางการด้วยตนเอง (Authorities never ask for transfers)."
    ),
    "IND_BLACKMAIL_EXTORTION": (
        "DO_NOT_PAY_BLACKMAIL",
        "Do not pay and do not reply. These threats are sent in bulk and are almost always bluffs. Keep the message as evidence and report it.",
        "ห้ามจ่ายเงินและไม่ต้องตอบกลับ ข้อความข่มขู่ลักษณะนี้ส่งแบบหว่านและมักไม่มีมูล เก็บหลักฐานไว้และแจ้งความ (Do not pay; report it)."
    ),
    "IND_REMOTE_ACCESS_TOOL": (
        "REFUSE_REMOTE_ACCESS",
        "Do not install apps or share your screen at a stranger's request. Install apps only from the official app store.",
        "ห้ามติดตั้งแอปหรือแชร์หน้าจอตามคำขอของคนแปลกหน้า ติดตั้งแอปจากสโตร์ทางการเท่านั้น (Never install apps or share your screen on request)."
    ),
    "IND_FAKE_VIRUS_ALERT": (
        "SCAN_DEVICE_YOURSELF",
        "Do not call the number or install anything from this message. Close it and scan your device with the antivirus program you already have.",
        "ห้ามโทรหรือติดตั้งโปรแกรมใด ๆ จากข้อความนี้ ให้ปิดข้อความแล้วสแกนเครื่องด้วยโปรแกรมป้องกันไวรัสที่คุณมีอยู่ (Scan your device with your own antivirus)."
    ),
    "IND_INVOICE_PHONE_TRAP": (
        "DO_NOT_CALL_NUMBER",
        "Do not call the phone number in the message. Check your real account or card statement for the charge instead.",
        "ห้ามโทรไปยังเบอร์ในข้อความ ให้ตรวจสอบรายการเรียกเก็บเงินจากบัญชีหรือใบแจ้งยอดจริงของคุณแทน (Do not call the number shown)."
    ),
    "IND_STORAGE_RENEWAL_LURE": (
        "CHECK_STORAGE_YOURSELF",
        "Do not use the button or link in the message. Open your real storage app (for example in your phone's settings) and check your space and payment there.",
        "อย่ากดปุ่มหรือลิงก์ในข้อความ ให้เปิดแอปพื้นที่เก็บข้อมูลจริงของคุณ (เช่น ในการตั้งค่าโทรศัพท์) แล้วตรวจสอบพื้นที่และการชำระเงินที่นั่น (Check your storage in its real app, not through this message)."
    ),
    "IND_IMPOSSIBLE_SENDER_ADDRESS": (
        "CHECK_SENDER_ADDRESS",
        "Look at the full sender address, not only the name. Anyone can choose any name. Do not reply to this address.",
        "ตรวจสอบที่อยู่อีเมลผู้ส่งแบบเต็ม ไม่ใช่แค่ชื่อ เพราะใครก็ตั้งชื่ออะไรก็ได้ และอย่าตอบกลับที่อยู่นี้ (Check the full sender address and do not reply)."
    ),
    "IND_ADDRESS_AS_SENDER_NAME": (
        "CHECK_SENDER_ADDRESS",
        "Look at the full sender address, not only the name. Anyone can choose any name. Do not reply to this address.",
        "ตรวจสอบที่อยู่อีเมลผู้ส่งแบบเต็ม ไม่ใช่แค่ชื่อ เพราะใครก็ตั้งชื่ออะไรก็ได้ และอย่าตอบกลับที่อยู่นี้ (Check the full sender address and do not reply)."
    ),
    "IND_TASK_JOB_SCAM": (
        "REFUSE_ADVANCE_PAYMENT",
        "Real employers and investments never ask you to pay or deposit money first. Do not transfer funds or move the chat to a private app.",
        "งานหรือการลงทุนจริงจะไม่ให้โอนเงินหรือเติมเงินก่อน ห้ามโอนเงินและอย่าย้ายไปคุยในแอปส่วนตัว (Never pay up front for a job or investment)."
    ),
    "IND_ADVANCE_FEE": (
        "REFUSE_ADVANCE_PAYMENT",
        "Do not pay the fee through this message. Check with the courier or organisation through its official website or app first.",
        "ห้ามชำระค่าธรรมเนียมผ่านข้อความนี้ ให้ตรวจสอบกับบริษัทขนส่งหรือหน่วยงานผ่านเว็บไซต์หรือแอปทางการก่อน (Do not pay the fee; check officially first)."
    ),
    "IND_LOAN_REFUND_LURE": (
        "REFUSE_ADVANCE_PAYMENT",
        "Genuine lenders and tax offices never charge a fee before paying you. Do not send a deposit or your banking details.",
        "ผู้ให้กู้และหน่วยงานภาษีจริงจะไม่เก็บค่าธรรมเนียมก่อนจ่ายเงิน ห้ามโอนค่ามัดจำหรือให้ข้อมูลบัญชี (Never pay a fee to receive money)."
    ),
}


def generate_remediation_plan(
    risk_assessment: Dict[str, Any],
    brand_integrity: Dict[str, Any],
    detected_languages: Optional[List[str]] = None
) -> List[Dict[str, Any]]:
    """
    Generates tailored, prioritized guidance for the user based on risk severity and detected attack vectors.
    Provides localized bilingual guidance when Thai language is detected.
    """
    tier = risk_assessment.get("severity_tier", "MEDIUM")
    brand_name = brand_integrity.get("brand_name")
    is_thai = bool(detected_languages and "th" in detected_languages)
    codes = {ind.get("code") for ind in risk_assessment.get("indicators", [])}
    steps: List[Dict[str, str]] = []

    def step(action_type: str, en: str, th: str):
        steps.append({"action_type": action_type, "instruction": th if is_thai else en})

    if tier in ("CRITICAL", "HIGH", "MEDIUM"):
        # Scam-specific advice comes first: it is the most useful thing the user can read
        seen_types = set()
        for code, (action_type, en, th) in _SPECIFIC_ADVICE.items():
            if code in codes and action_type not in seen_types:
                seen_types.add(action_type)
                step(action_type, en, th)

    if tier in ("CRITICAL", "HIGH"):
        step(
            "AVOID_INTERACTION",
            "DO NOT click any links, open attachments, or scan the QR code in this message.",
            "ห้ามคลิกลิงก์ สแกน QR Code หรือแอด LINE จากข้อความนี้เด็ดขาด (DO NOT click any links, open attachments, or scan QR codes)."
        )
        step(
            "PROTECT_CREDENTIALS",
            "DO NOT enter your username, password, banking PIN, or credit card details.",
            "ห้ามกรอกรหัสผ่าน, PIN บัตร, รหัส OTP หรือข้อมูลบัตรประชาชน/บัตรเครดิตเด็ดขาด (DO NOT enter passwords, OTP, or credit card details)."
        )

        official_domains = brand_integrity.get("official_domains") or []
        if brand_name and official_domains:
            official_url = official_domains[0]
            step(
                "VERIFY_OFFICIALLY",
                f"If you are concerned about your {brand_name} account, open a fresh browser window and manually type '{official_url}' to sign in securely.",
                f"หากมีข้อสงสัยเกี่ยวกับบัญชี {brand_name} ให้เปิดเว็บเบราว์เซอร์ใหม่แล้วพิมพ์ '{official_url}' เพื่อเข้าสู่ระบบโดยตรง (Verify directly via official website)."
            )
        else:
            step(
                "VERIFY_OFFICIALLY",
                "If you know the company that claims to have sent this, go to its official website by typing the address yourself, or use its official app.",
                "หากเป็นข้อความแอบอ้าง ให้ติดต่อองค์กรหรือหน่วยงานนั้นโดยตรงผ่านช่องทางทางการที่น่าเชื่อถือ (Verify officially via trusted channel)."
            )

        step(
            "REPORT_AND_DELETE",
            "Block the sender and report this message as phishing or junk in your email or messaging app.",
            "บล็อกผู้ส่งและรายงานข้อความเป็นสแปมหรือมิจฉาชีพทันที (Block sender and report as phishing)."
        )
    elif tier == "MEDIUM":
        step(
            "PROCEED_WITH_CAUTION",
            "Do not follow links in this message until you independently confirm who sent it.",
            "โปรดระมัดระวัง อย่ากดลิงก์จนกว่าจะตรวจสอบตัวตนผู้ส่งได้แน่ชัด (Do not follow links until sender is verified)."
        )
        step(
            "CONTACT_SENDER_SEPARATELY",
            "Call the company or sender using a known, trusted phone number from their official website or the back of your card.",
            "ติดต่อบริษัทหรือผู้ส่งโดยใช้เบอร์โทรศัพท์ทางการที่ค้นหาด้วยตนเอง หรือเบอร์หลังบัตร (Call official verified number directly)."
        )
    else:
        # LOW TIER - Safety vigilance
        step(
            "GENERAL_VIGILANCE",
            "Although few scam indicators were detected, remain vigilant. Never provide passwords or verification codes over email or text messages.",
            "แม้จะตรวจพบสัญญาณหลอกลวงน้อย แต่ควรระมัดระวังอยู่เสมอ อย่าเปิดเผยรหัสผ่านหรือรหัส OTP (Never share passwords or OTP codes)."
        )
        step(
            "INDEPENDENT_CHECK",
            "If an email or message requests payment, always verify invoice details through direct phone contact before transferring money.",
            "หากมีการร้องขอการชำระเงิน ให้ตรวจสอบความถูกต้องผ่านการติดต่อโดยตรงก่อนโอนเงินเสมอ (Verify payments directly before transferring money)."
        )

    return [
        {"priority": idx, "action_type": s["action_type"], "instruction": s["instruction"]}
        for idx, s in enumerate(steps, start=1)
    ]
