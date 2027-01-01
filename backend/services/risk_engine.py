"""
Multi-Factor Scam Risk Engine.
Aggregates perception and analytical indicators using weighted scoring,
message-level text archetypes, safety guardrails, and threat overrides.
Implements FR-RSK-01 through FR-RSK-07 and AC-RSK-01 to AC-RSK-05.

Scoring model: every indicator contributes its weight once; the sum is clamped to 0-100.
"""

from typing import Dict, Any, List, Optional, Set, Tuple
from backend.config import settings

# Text archetypes that must never be cancelled out by the authenticity discount: quoting an
# official link does not make a request for an OTP, gift cards or a bank transfer legitimate.
_NON_DISCOUNTABLE = {
    "IND_GOV_AUTHORITY_EXTORTION", "IND_FAMILY_IMPERSONATION", "IND_OTP_SHARING_REQUEST",
    "IND_GIFT_CARD_REQUEST", "IND_BLACKMAIL_EXTORTION", "IND_REMOTE_ACCESS_TOOL",
    "IND_INVOICE_PHONE_TRAP", "IND_TASK_JOB_SCAM"
}

# Archetypes that ask the reader for money, credentials or personal data
_REQUEST_CODES = {
    "IND_CREDENTIAL_FORM", "IND_DELIVERY_SMISHING", "IND_PAYMENT_DEMAND", "IND_REWARD_LURE",
    "IND_LOAN_REFUND_LURE", "IND_ADVANCE_FEE", "IND_ACCOUNT_DELETION_THREAT", "IND_INVOICE_PHONE_TRAP",
    "IND_STORAGE_RENEWAL_LURE"
}


# Used when the wording alone gave no category but other evidence (link, QR code, logo) raised the score
_CATEGORY_BY_CODE = [
    ("IND_THREAT_INTEL_MALICIOUS", "Known Phishing Website", "เว็บไซต์อันตราย (Known Phishing Website)"),
    ("IND_BRAND_IMPERSONATION", "Brand Impersonation", "แอบอ้างแบรนด์ (Brand Impersonation)"),
    ("IND_QUISHING_MISMATCH", "QR Code Phishing", "คิวอาร์โค้ดหลอกลวง (QR Code Phishing)"),
    ("IND_EXECUTABLE_QR", "QR Code Phishing", "คิวอาร์โค้ดหลอกลวง (QR Code Phishing)"),
    ("IND_CREDENTIAL_FORM", "Account Verification Phishing", "หลอกขโมยรหัสผ่านและข้อมูลส่วนบุคคล (Credential Harvesting)"),
]


def _resolve_category(text_category: str, tier: str, codes: Set[str], is_thai: bool) -> str:
    """Never labels a MEDIUM or higher result 'General / Low Risk'."""
    if tier == "LOW" or "Low Risk" not in text_category:
        return text_category
    for code, english, thai in _CATEGORY_BY_CODE:
        if code in codes:
            return thai if is_thai else english
    return "ลิงก์หรือข้อความน่าสงสัย (Suspicious Link or Message)" if is_thai else "Suspicious Link or Message"


def _url_signals(u: Dict[str, Any]) -> List[Tuple[int, str, str, str, str]]:
    """Returns (weight, code, category, title, explanation) for every deceptive trait of one URL."""
    if u.get("is_official_domain"):
        return []
    root = u.get("root_domain", "this address")
    signals: List[Tuple[int, str, str, str, str]] = []

    brand = u.get("lookalike_brand")
    if u.get("has_brand_in_subdomain"):
        signals.append((
            settings.WEIGHT_LOOKALIKE_DOMAIN, "IND_BRAND_SUBDOMAIN_SPOOF", "Domain Deception",
            "Brand Name Disguised in Subdomain",
            f"The link puts a trusted brand name at the front of the address to deceive you, but the site it really opens is '{root}'."
        ))
    elif brand:
        signals.append((
            settings.WEIGHT_LOOKALIKE_DOMAIN, "IND_LOOKALIKE_DOMAIN", "Domain Deception",
            f"Lookalike {brand} Web Address",
            f"The address '{root}' imitates {brand} (extra words, swapped digits or a small misspelling) but is not an official {brand} domain."
        ))
    if u.get("is_homoglyph"):
        signals.append((
            settings.WEIGHT_URL_HEURISTICS, "IND_HOMOGLYPH_ATTACK", "Domain Deception",
            "Lookalike Website Address (Homoglyph)",
            f"The website address '{root}' uses deceptive lookalike letters (such as Cyrillic substitution) to impersonate a legitimate site."
        ))
    if u.get("is_ip_host"):
        signals.append((
            settings.WEIGHT_IP_HOST, "IND_IP_ADDRESS_URL", "Domain Deception",
            "Direct IP Address Link",
            "The link points to a raw numeric address instead of a named website. Legitimate organizations do not send links like this."
        ))
    if u.get("has_userinfo"):
        signals.append((
            settings.WEIGHT_URL_HEURISTICS, "IND_URL_CREDENTIAL_TRICK", "Domain Deception",
            "Hidden Destination ('@' Trick)",
            f"The link contains an '@' sign. Everything before it is ignored by the browser, so it really opens '{root}'."
        ))
    if u.get("is_free_hosting"):
        signals.append((
            settings.WEIGHT_URL_HEURISTICS, "IND_FREE_HOSTING_ABUSE", "Disposable Infrastructure",
            "Disposable Free Cloud Hosting Phish",
            f"The site is deployed on a free developer/cloud hosting platform ('{root}'). Scammers frequently abuse free hosts to deploy short-lived credential harvesting pages."
        ))
    if u.get("is_high_entropy"):
        signals.append((
            20, "IND_HIGH_ENTROPY_DOMAIN", "Domain Deception",
            "Randomized / Machine-Generated Domain",
            f"The domain '{root}' looks like random characters (entropy {u.get('entropy', 0)}), a hallmark of disposable machine-generated phishing domains."
        ))
    if u.get("is_suspicious_tld"):
        suffix = (u.get("public_suffix") or "xyz").split(".")[-1]
        signals.append((
            20, "IND_SUSPICIOUS_TLD", "Domain Deception",
            "High-Risk Domain Extension",
            f"The domain uses '.{suffix}', an extension frequently used in temporary disposable scam sites."
        ))
    if u.get("has_deceptive_keywords"):
        signals.append((
            15, "IND_DECEPTIVE_DOMAIN_WORDS", "Domain Deception",
            "Official-Sounding Words in an Unknown Domain",
            f"The address '{root}' strings together words like 'secure', 'verify' or 'login' to look official, but it is not a recognised site."
        ))
    signals.sort(key=lambda s: s[0], reverse=True)
    return signals


def calculate_scam_risk(
    cv_objects: List[Dict[str, Any]],
    brand_integrity: Dict[str, Any],
    url_results: List[Dict[str, Any]],
    nlp_results: Dict[str, Any],
    qr_detections: List[Dict[str, Any]],
    image_quality_warning: Optional[str] = None
) -> Dict[str, Any]:
    """
    Computes calibrated composite risk score (0-100), severity tier,
    and granular indicator breakdown from multimodal signals and text classification.
    """
    score = 0
    indicators: List[Dict[str, Any]] = []
    threat_override = False

    def add(code: str, category: str, weight: int, title: str, explanation: str, box: Any = None, counts: bool = True):
        nonlocal score
        if counts:
            score += weight
        indicators.append({
            "code": code, "category": category, "weight": weight,
            "title": title, "explanation": explanation, "box": box
        })

    # 1. Threat Intelligence Indicator (FR-RSK-02, FR-RSK-04)
    malicious_urls = [u for u in url_results if u.get("threat_status") == "MALICIOUS"]
    if malicious_urls:
        threat_override = True
        add(
            "IND_THREAT_INTEL_MALICIOUS", "Threat Intelligence", settings.WEIGHT_THREAT_INTEL,
            "Known Malicious Website Detected",
            f"The address '{malicious_urls[0].get('root_domain', 'in this message')}' is listed as malicious or phishing in the local threat list.",
            malicious_urls[0].get("box")
        )

    # 2. Brand Impersonation / Domain Mismatch (FR-BRD-04)
    if brand_integrity.get("is_impersonation"):
        brand_name = brand_integrity.get("brand_name") or "a known brand"
        mismatches = brand_integrity.get("mismatched_urls") or ["an external domain"]
        if brand_integrity.get("free_email_impersonation"):
            title = f"Fake {brand_name} Notice from Free Email"
            expl = (f"The message claims to be from {brand_name}, but involves a free personal email address "
                    f"({mismatches[-1]}). Official corporate notices never come from free personal email accounts.")
        elif brand_integrity.get("sender_domain_mismatch"):
            title = f"'{brand_name}' Sender with Another Company's Address"
            expl = (f"The sender is called {brand_name}, but the address belongs to '{brand_integrity['sender_domain_mismatch']}', "
                    f"which is not a known {brand_name} address.")
        else:
            title = f"Fake {brand_name} Impersonation"
            expl = (f"This content uses {brand_name} branding, but the link leads to '{mismatches[0]}', "
                    f"which is NOT an official {brand_name} website.")
        add("IND_BRAND_IMPERSONATION", "Brand Impersonation", settings.WEIGHT_BRAND_MISMATCH, title, expl,
            brand_integrity.get("brand_box"))

    # 3. High-Risk URL Heuristics. The single worst link is scored: its strongest trait at full
    #    weight plus its second trait at half weight (so one bad link cannot exhaust the scale).
    worst_signals: List[Tuple[int, str, str, str, str]] = []
    worst_total = 0
    worst_box = None
    for u in url_results:
        for candidate in (u, u.get("destination") or {}):
            sigs = _url_signals(candidate) if candidate else []
            total = (sigs[0][0] if sigs else 0) + (sigs[1][0] // 2 if len(sigs) > 1 else 0)
            if total > worst_total:
                worst_total, worst_signals, worst_box = total, sigs, u.get("box")
    for rank, (weight, code, category, title, expl) in enumerate(worst_signals[:2]):
        add(code, category, weight if rank == 0 else weight // 2, title, expl, worst_box)
    # A form or document that anyone can share is harmless by itself, but it is no proof of a genuine
    # sender either, and no place to ask for a password or payment (see step 6).
    has_untrusted_link = bool(worst_signals) or any(
        u.get("is_shared_document") or (u.get("destination") or {}).get("is_shared_document") for u in url_results
    )

    # 3b. URL Shortener & Truncation Checks
    for u in url_results:
        if u.get("is_shortener"):
            has_untrusted_link = True
            if u.get("unshortened_url"):
                add(
                    "IND_URL_SHORTENER_RESOLVED", "Dynamic URL Inspection", 10,
                    "Short Link Resolved to Its Real Destination",
                    f"The short link '{u['full_url']}' redirects to '{u['unshortened_url']}' "
                    f"(domain: '{u.get('unshortened_domain') or 'N/A'}'). The destination was inspected without visiting it.",
                    u.get("box")
                )
            else:
                add(
                    "IND_URL_SHORTENER_MASK", "Domain Deception", 15,
                    "Masked Destination (URL Shortener)",
                    f"The link '{u['full_url']}' hides its real destination behind a link-shortening service "
                    f"({u.get('root_domain', '')}). Scammers use shorteners to conceal malicious sites.",
                    u.get("box")
                )
            break

    for u in url_results:
        if u.get("is_truncated"):
            add(
                "IND_TRUNCATED_URL", "Interface Advisory", 5,
                "Visually Truncated URL on Screen",
                f"The link '{u['full_url']}' appears clipped or truncated with an ellipsis on screen. "
                f"The true full address cannot be verified from the screenshot alone.",
                u.get("box"), counts=False
            )
            break

    # 4. Deceptive / Executable QR Codes
    for qr in qr_detections:
        if qr.get("is_executable"):
            add(
                "IND_EXECUTABLE_QR", "QR Phishing (Quishing)", settings.WEIGHT_MALICIOUS_QR,
                "Dangerous QR Code Action",
                "This QR code triggers a device action (such as sending an SMS, dialling a number or opening an app) rather than opening a standard web page.",
                qr.get("box")
            )
            break
    else:
        qr_urls = [q for q in qr_detections if q.get("is_url")]
        # With several codes in the picture, report the one that leads somewhere suspicious
        bad_payloads = {
            u.get("full_url") for u in url_results
            if u.get("source_type") == "QR_CODE" and u.get("threat_status") in ("SUSPICIOUS", "MALICIOUS")
        }
        qr_urls.sort(key=lambda q: str(q.get("payload")) not in bad_payloads)
        hosts = {u.get("full_url"): u.get("root_domain") for u in url_results}
        destination = hosts.get(qr_urls[0].get("payload")) or str(qr_urls[0].get("payload"))[:120] if qr_urls else ""
        if qr_urls and (brand_integrity.get("is_impersonation") or any(
            u.get("source_type") == "QR_CODE" and u.get("threat_status") in ("SUSPICIOUS", "MALICIOUS") for u in url_results
        )):
            add(
                "IND_QUISHING_MISMATCH", "QR Phishing (Quishing)", settings.WEIGHT_MALICIOUS_QR,
                "Suspicious QR Code Destination",
                f"This QR code directs your phone to an external website: {destination}. "
                f"The full link is '{str(qr_urls[0].get('payload'))[:120]}', and it could not be matched to an official site.",
                qr_urls[0].get("box")
            )
        elif qr_urls:
            add(
                "IND_QR_DESTINATION", "QR Code", 0, "Where This QR Code Goes",
                f"This QR code directs your phone to an external website: {destination}. "
                f"Check that this is the address you expect before scanning it.",
                qr_urls[0].get("box"), counts=False
            )

    # 5. Text archetypes (each counted once) and credential capture
    findings = nlp_results.get("category_findings")
    # A password field only counts when the input box was actually seen in the pixels
    password_fields = [
        o for o in cv_objects
        if o.get("object_class") == "password_field" and o.get("visually_grounded", o.get("confidence", 0) >= 0.75)
    ]
    credential_done = False

    if findings is not None:
        for f in findings:
            title, box, weight = f["title"], f.get("box"), f["weight"]
            expl = f["explanation"]
            if f.get("quote"):
                expl = f'"{f["quote"][:160]}" — {expl}'
            if f["code"] == "IND_CREDENTIAL_FORM":
                credential_done = True
                if password_fields:
                    weight = max(weight, settings.WEIGHT_PASSWORD_FORM) + 5
                    box = box or password_fields[0].get("box")
            add(f["code"], f.get("category") or title, weight, title, expl, box)
    else:
        # Legacy flag interface (callers that only supply boolean NLP flags)
        if nlp_results.get("has_urgency"):
            add("IND_URGENCY_PRESSURE", "Psychological Manipulation", settings.WEIGHT_URGENCY_LANGUAGE,
                "Urgent Pressure / Threat Tactics",
                "The message demands immediate action or threatens account suspension. Scammers create artificial urgency so you act before verifying.")
        if nlp_results.get("has_financial_request") and nlp_results.get("extracted_phones"):
            add("IND_INVOICE_PHONE_TRAP", "Support Helpline / Vishing Trap", 25,
                "Fake Invoice Support Phone Trap",
                f"Contains billing claims combined with a contact number ({nlp_results['extracted_phones'][0]}). Scammers use this to get you to call fake call centers.")
        elif nlp_results.get("has_financial_request"):
            add("IND_FINANCIAL_REQUEST", "Financial Request", settings.WEIGHT_FINANCIAL_REQUEST,
                "Payment or Billing Request",
                "The message asks for a payment or refers to a charge. Verify it through the organisation's official channel.")
        if nlp_results.get("has_reward"):
            add("IND_REWARD_LURE", "Reward Manipulation", settings.WEIGHT_REWARD_LURE,
                "Unsolicited Prize or Giveaway Lure",
                "The message promises prizes, gift cards, or cash payouts to lure you into sharing personal or financial details.")
        if nlp_results.get("has_family_impersonation"):
            add("IND_FAMILY_IMPERSONATION", "Social Engineering", 30,
                "Family Impersonation / Emergency Phone Scam",
                "Contains conversational cues claiming a lost phone or new number from family, typical of emergency fund transfer scams.")
        if nlp_results.get("has_job_task_scam"):
            add("IND_TASK_JOB_SCAM", "Advance-Fee / Employment Scam", 25,
                "Fake Online Job / Task Scam Lure",
                "Offers unrealistic daily income or product-rating tasks to lure you into advance-fee schemes.")
        if nlp_results.get("has_gov_extortion"):
            add("IND_GOV_AUTHORITY_EXTORTION", "Authority Coercion", 35,
                "Government / Law Enforcement Coercion Threat",
                "Cites police warrants, court summons, or money laundering charges to panic you into transferring funds.")

    if not credential_done and (password_fields or (findings is None and nlp_results.get("has_credential_request"))):
        add(
            "IND_CREDENTIAL_FORM", "Credential Harvesting", settings.WEIGHT_PASSWORD_FORM,
            "Password / Credential Request",
            "The screenshot shows a field asking for your confidential password or PIN. Scammers use fake forms to steal accounts.",
            password_fields[0].get("box") if password_fields else None
        )

    # 6. A request for money/credentials that sends you to an untrusted link is the core phishing pattern
    codes = {i["code"] for i in indicators}
    if has_untrusted_link and (codes & _REQUEST_CODES) and "IND_COMPOUND_PRESSURE" not in codes:
        add(
            "IND_REQUEST_VIA_UNTRUSTED_LINK", "Compound Social Engineering", 15,
            "Sensitive Request Routed Through an Untrusted Link",
            "The message asks for money, credentials or personal details and directs you to a link that is not a recognised official website."
        )

    # Authenticity Discount (FR-RSK-05): official domain of the claimed brand, no credential form on
    # screen, no malicious/suspicious link, and no archetype that an official link cannot excuse.
    text_score = nlp_results.get("text_phishing_score", 0)
    if (brand_integrity.get("is_authentic_match") and not password_fields and not malicious_urls
            and not has_untrusted_link and not (codes & _NON_DISCOUNTABLE)):
        score = max(0, score + settings.AUTHENTICITY_DISCOUNT)

    # Threat Override Enforcement (FR-RSK-04)
    if threat_override and score < settings.THREAT_OVERRIDE_MIN_SCORE:
        score = settings.THREAT_OVERRIDE_MIN_SCORE

    # Clamp composite score to [0, 100]
    final_score = max(0, min(100, int(score)))

    # Categorize Severity Tier (FR-RSK-03)
    if final_score <= settings.TIER_LOW_MAX:
        severity_tier = "LOW"
    elif final_score <= settings.TIER_MEDIUM_MAX:
        severity_tier = "MEDIUM"
    elif final_score <= settings.TIER_HIGH_MAX:
        severity_tier = "HIGH"
    else:
        severity_tier = "CRITICAL"

    # Synthesize Executive Summary based on actual findings
    primary_category = _resolve_category(
        nlp_results.get("primary_category", "General"), severity_tier, {i["code"] for i in indicators},
        "th" in (nlp_results.get("detected_languages") or [])
    )
    scored = [i for i in indicators if i["weight"] > 0]
    if severity_tier == "CRITICAL":
        exec_summary = (
            f"This content is classified as: {primary_category}. "
            f"The analysis found {len(scored)} deceptive indicators that match known scam patterns, "
            f"such as steering you to an unverified site, asking for passwords or payments, or pushing you to call a fraudulent helpline."
        )
    elif severity_tier == "HIGH":
        exec_summary = (
            f"High scam probability detected ({primary_category}). "
            f"The content shows strong social engineering manipulation, coercive deadlines, or unverified contact links."
        )
    elif severity_tier == "MEDIUM":
        exec_summary = (
            f"Caution advised. This content has suspicious characteristics ({primary_category}). "
            f"Independently verify who sent this before taking any requested action or clicking links."
        )
    else:
        # Strict Safety Guardrail: Never claim completely safe
        exec_summary = (
            "Few scam indicators were detected in this content. However, automated systems cannot "
            "guarantee complete safety. Always verify sender identity directly before sharing passwords or payments."
        )

    # 7. Unclear screenshot: a low score means little when the text could not be read (TC-EDGE-02)
    if image_quality_warning:
        add("IND_UNCLEAR_IMAGE", "Image Advisory", 0, "Image Text Unclear", image_quality_warning, counts=False)
        if severity_tier == "LOW":
            exec_summary = f"{image_quality_warning} {exec_summary}"

    # 8. Unsupported Language Advisory
    if not nlp_results.get("is_language_supported", True):
        warning_msg = nlp_results.get("language_warning") or (
            "The text contains an unsupported language. "
            "ScamLens currently supports Thai, English, Spanish, French, German, Chinese, and Japanese. "
            "Analysis accuracy for this language may be limited."
        )
        add("IND_UNSUPPORTED_LANGUAGE", "Language Advisory", 0, "Unsupported Language Advisory", warning_msg, counts=False)

    return {
        "composite_risk_score": final_score,
        "severity_tier": severity_tier,
        "primary_category": primary_category,
        "threat_override_applied": threat_override,
        "text_phishing_score": text_score,
        "indicators": indicators,
        "executive_summary": exec_summary,
        "is_language_supported": nlp_results.get("is_language_supported", True),
        "unsupported_languages": nlp_results.get("unsupported_languages", []),
        "language_warning": nlp_results.get("language_warning")
    }
