"""
Brand Impersonation and Identity Verification Subsystem.
Cross-references detected logos, text brand claims, extracted URLs, and sender email headers.
Implements FR-BRD-01 to FR-BRD-05 and AC-BRD-01 to AC-BRD-03.
"""

import re
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from backend.database.models import BrandModel
from backend.services.brand_aliases import SHARED_DOCUMENT_HOSTS, USER_PUBLISHED_HOSTS, find_brand_mention
from backend.services.sender_checks import read_mail_parties, recipient_addresses
from backend.services.url_analyzer import is_service_word

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "yandex.com", "mail.com",
    "proton.me", "protonmail.com", "live.com", "icloud.com", "gmx.com", "zoho.com", "qq.com", "163.com"
}
EMAIL_REGEX = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,10}))\b")

# Genuine senders that do not use the brand's website address
BRAND_MAIL_DOMAINS = ["facebookmail.com"]


def _is_own_company(sender_name: str, domain: str) -> bool:
    """'Apple Pie Shop <hello@applepieshop.com>': the address repeats the other words of the name, so it fits."""
    site = domain.replace("-", "")
    words = re.findall(r"[a-z]{3,}", sender_name.lower())
    return any(w in site and not is_service_word(w) for w in words[1:])


def _host_matches(host: str, domains: List[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _empty_result() -> Dict[str, Any]:
    return {
        "has_brand": False,
        "brand_name": None,
        "detected_brands": [],
        "is_impersonation": False,
        "is_authentic_match": False,
        "free_email_impersonation": False,
        "sender_domain_mismatch": None,
        "lookalike_domain": False,
        "official_domains": [],
        "mismatched_urls": [],
        "brand_box": None
    }


def verify_brand_integrity(
    detected_objects: List[Dict[str, Any]],
    analyzed_urls: List[Dict[str, Any]],
    ocr_text: str,
    db: Session
) -> Dict[str, Any]:
    """
    Evaluates whether the content exhibits brand impersonation or verified brand authenticity.

    A brand counts as "claimed" when its logo/name appears on screen, is named in the text, or is
    imitated by a link's domain. A link is:
      * authentic  - it belongs to an official domain of a claimed brand,
      * neutral    - it belongs to the official domain of some *other* catalog brand,
      * mismatched - it belongs to no official domain at all (evidence of impersonation).
    """
    all_brands = db.query(BrandModel).filter(BrandModel.is_active == True).all()  # noqa: E712
    domains_by_brand = {b.brand_name: [d.domain_pattern.lower() for d in b.domains] for b in all_brands}
    all_official = [d for doms in domains_by_brand.values() for d in doms]

    # brand name -> order key (lower = more prominent). Deterministic, unlike set iteration.
    claimed: Dict[str, float] = {}
    brand_boxes: Dict[str, Any] = {}

    # 1. Brands shown visually (logo / header wordmark)
    for obj in detected_objects:
        if obj.get("object_class") == "brand_logo" and obj.get("matched_brand") in domains_by_brand:
            b_name = obj["matched_brand"]
            box = obj.get("box") or {}
            claimed.setdefault(b_name, -1000.0 + float(box.get("ymin", 0.5)))
            brand_boxes.setdefault(b_name, obj.get("box"))
        elif obj.get("object_class") == "brand_logo" and obj.get("matched_brand"):
            # Logo for a brand name not in the DB catalog (kept for backward compatibility)
            b_name = obj["matched_brand"]
            claimed.setdefault(b_name, -1000.0)
            brand_boxes.setdefault(b_name, obj.get("box"))

    # 2. Brands named in the text (word-boundary matching; a brand word inside a link also counts)
    text = ocr_text or ""
    for b in all_brands:
        pos = find_brand_mention(b.brand_name, text)
        if pos is not None:
            claimed.setdefault(b.brand_name, float(pos))

    # 3. Brands imitated by a link's domain (paypa1.com -> PayPal)
    lookalike_brands = set()
    for u in analyzed_urls:
        for candidate in (u.get("lookalike_brand"), (u.get("destination") or {}).get("lookalike_brand")):
            if candidate:
                lookalike_brands.add(candidate)
                claimed.setdefault(candidate, 500000.0)

    if not claimed:
        return _empty_result()

    ordered = sorted(claimed, key=lambda n: claimed[n])
    # Prefer a brand that a link is actively imitating; otherwise the most prominent claim
    primary_brand = next((n for n in ordered if n in lookalike_brands), ordered[0])
    claimed_domains = [d for n in ordered for d in domains_by_brand.get(n, [])]
    official_domains = domains_by_brand.get(primary_brand, [])

    impersonation_found = False
    authentic_found = False
    free_email_impersonation = False
    lookalike_domain = False
    mismatched_urls: List[str] = []
    mismatch_box = None

    # Check 1: where do the links really go?
    for url_item in analyzed_urls:
        dest = url_item.get("destination") or {}
        effective = dest if dest.get("netloc") else url_item
        host = (effective.get("netloc") or effective.get("root_domain") or "").lower()
        root = (effective.get("root_domain") or "").lower()
        if not host:
            continue

        if host in SHARED_DOCUMENT_HOSTS:
            continue  # anyone can share a form or document there: not evidence either way
        user_published = host in USER_PUBLISHED_HOSTS
        if not user_published and (_host_matches(host, claimed_domains) or root in claimed_domains):
            authentic_found = True
        elif not user_published and (_host_matches(host, all_official) or root in all_official):
            continue  # official site of a different known brand: not evidence either way
        elif url_item.get("is_shortener") and not dest.get("netloc"):
            continue  # unresolved short link: reported separately by the risk engine
        else:
            impersonation_found = True
            mismatched_urls.append(url_item["full_url"])
            mismatch_box = mismatch_box or url_item.get("box")
            if effective.get("lookalike_brand") or url_item.get("lookalike_brand"):
                lookalike_domain = True

    # Check 2: corporate brand "writing" from a free personal mailbox (PayPal <...@gmail.com>).
    # The reader's own address, in the To line or the greeting, says nothing about the sender.
    readers = recipient_addresses(text)
    for address, ed in EMAIL_REGEX.findall(text):
        ed_low = ed.lower()
        if address.lower() in readers:
            continue
        if ed_low in FREE_EMAIL_DOMAINS and not _host_matches(ed_low, official_domains):
            free_email_impersonation = True
            impersonation_found = True
            mismatched_urls.append(f"email sender: @{ed_low}")

    # Check 3: the sender is called like a brand, but the address belongs to somebody else
    sender_domain_mismatch = None
    for party in read_mail_parties(text):
        named = [n for n in ordered if party.role == "from" and find_brand_mention(n, party.name) is not None]
        if (named and party.domain not in FREE_EMAIL_DOMAINS and not _host_matches(party.domain, all_official)
                and not _host_matches(party.domain, BRAND_MAIL_DOMAINS) and not _is_own_company(party.name, party.domain)):
            sender_domain_mismatch = party.domain
            impersonation_found = True
            primary_brand = primary_brand if primary_brand in named else named[0]
            official_domains = domains_by_brand.get(primary_brand, [])
            mismatched_urls.append(f"email sender: @{party.domain}")
            break

    return {
        "has_brand": True,
        "brand_name": primary_brand,
        "detected_brands": ordered,
        "is_impersonation": impersonation_found,
        "is_authentic_match": authentic_found and not impersonation_found,
        "free_email_impersonation": free_email_impersonation,
        "sender_domain_mismatch": sender_domain_mismatch,
        "lookalike_domain": lookalike_domain,
        "official_domains": official_domains,
        "mismatched_urls": mismatched_urls,
        # Point at the logo when it was seen, otherwise at the link that gives the impersonation away
        "brand_box": brand_boxes.get(primary_brand) or mismatch_box
    }
