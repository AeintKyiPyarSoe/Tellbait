"""
Shared brand alias table used by the brand matcher, the visual detector and the URL analyzer.

Keys are the exact `brand_name` values from backend/database/seed.py (the Brand Catalog).
Aliases are the names a brand is commonly written as in messages and on screenshots.
"""

import re
from typing import Dict, List, Optional, Tuple

EXTRA_BRAND_ALIASES: Dict[str, List[str]] = {
    # Postal & Shipping
    "USPS": ["usps", "united states postal service", "us postal service"],
    "UPS": ["ups", "united parcel service"],
    "FedEx": ["fedex", "federal express"],
    "DHL": ["dhl", "dhl express"],
    "Royal Mail": ["royal mail", "royalmail"],
    # Financial & Payments
    "PayPal": ["paypal", "pay pal"],
    "Chase Bank": ["chase bank", "chase", "jpmorgan"],
    "Bank of America": ["bank of america", "bofa"],
    "Wells Fargo": ["wells fargo", "wellsfargo"],
    "Citibank": ["citibank", "citi bank", "citi"],
    "Capital One": ["capital one", "capitalone"],
    "Venmo": ["venmo"],
    "Cash App": ["cash app", "cashapp"],
    "Zelle": ["zelle"],
    # Tech Support / Invoices
    "Geek Squad": ["geek squad", "geeksquad"],
    "Norton LifeLock": ["norton", "lifelock"],
    "McAfee": ["mcafee"],
    # Big Tech & Cloud
    "Microsoft": ["microsoft", "office 365", "microsoft 365", "outlook", "onedrive", "windows defender"],
    "Apple": ["apple", "icloud", "apple id", "app store"],
    "Google": ["google", "gmail", "youtube"],
    "Amazon": ["amazon", "amazon prime", "prime video"],
    # Streaming
    "Netflix": ["netflix"],
    "Spotify": ["spotify"],
    "Disney+": ["disney+", "disney plus"],
    "Steam": ["steam"],
    # Social Media & Messaging
    "Meta / Facebook": ["facebook", "meta", "instagram", "messenger"],
    "WhatsApp": ["whatsapp"],
    "Telegram": ["telegram"],
    "Twitter / X": ["twitter"],
    "LinkedIn": ["linkedin"],
    # Crypto
    "Binance": ["binance"],
    "Coinbase": ["coinbase"],
    "MetaMask": ["metamask"],
    "Bitkub": ["bitkub"],
    "Trust Wallet": ["trust wallet", "trustwallet"],
    # Thai banking & payments
    "Kasikornbank / KBank (กสิกรไทย)": ["kasikornbank", "kasikorn", "kbank", "k plus", "k+", "กสิกรไทย", "กสิกร"],
    "Siam Commercial Bank / SCB (ไทยพาณิชย์)": ["siam commercial bank", "scb", "scb easy", "ไทยพาณิชย์"],
    "Krungthai Bank / KTB (กรุงไทย)": ["krungthai", "ktb", "กรุงไทย", "เป๋าตัง"],
    "Bangkok Bank / BBL (กรุงเทพ)": ["bangkok bank", "bbl", "bualuang", "ธนาคารกรุงเทพ"],
    "Krungsri / BAY (กรุงศรี)": ["krungsri", "กรุงศรี"],
    "TrueMoney Wallet (ทรูมันนี่)": ["truemoney", "true money", "ทรูมันนี่"],
    "Government Savings Bank / GSB (ธนาคารออมสิน)": ["government savings bank", "gsb", "ออมสิน"],
    "TTB Bank (ทีเอ็มบีธนชาต)": ["ttb", "ทีเอ็มบีธนชาต", "ทีทีบี"],
    "BAAC (ธนาคารเพื่อการเกษตรและสหกรณ์การเกษตร / ธ.ก.ส.)": ["baac", "ธ.ก.ส.", "ธกส"],
    # Thai postal & logistics
    "Thailand Post (ไปรษณีย์ไทย)": ["thailand post", "thailandpost", "ไปรษณีย์ไทย"],
    "Flash Express": ["flash express", "flashexpress", "แฟลช เอ็กซ์เพรส"],
    "Kerry Express Thailand": ["kerry express", "kerry", "เคอรี่"],
    "J&T Express Thailand": ["j&t express", "j&t", "jt express"],
    # Thai telco, commerce & government
    "AIS (เอไอเอส)": ["ais", "เอไอเอส"],
    "True / Dtac (ดีแทค)": ["dtac", "truemove", "true", "ดีแทค", "ทรูมูฟ"],
    "LINE Thailand": ["line", "ไลน์"],
    "Revenue Department Thailand (กรมสรรพากร)": ["revenue department", "กรมสรรพากร", "สรรพากร"],
    "Shopee Thailand": ["shopee", "ช้อปปี้"],
    "Lazada Thailand": ["lazada", "ลาซาด้า"],
    "TikTok Shop": ["tiktok"],
    "Royal Thai Police (สำนักงานตำรวจแห่งชาติ)": ["royal thai police", "สำนักงานตำรวจแห่งชาติ", "ตำรวจไซเบอร์"],
    "Department of Special Investigation / DSI (กรมสอบสวนคดีพิเศษ)": ["department of special investigation", "dsi", "กรมสอบสวนคดีพิเศษ"],
    "Department of Lands (กรมที่ดิน)": ["department of lands", "กรมที่ดิน"],
    "Social Security Office (สำนักงานประกันสังคม)": ["social security office", "ประกันสังคม"],
    "Provincial Electricity Authority / PEA (การไฟฟ้าส่วนภูมิภาค)": ["provincial electricity authority", "pea", "การไฟฟ้าส่วนภูมิภาค", "การไฟฟ้า"],
}

# Aliases that are also everyday words. They only count as a brand mention when written the way a
# brand is written (capitalised / upper-case), e.g. "Apple" or "LINE" but not "apple" or "line".
CASE_SENSITIVE_ALIASES = {
    "apple", "chase", "steam", "meta", "line", "true", "citi", "ups", "kerry", "norton",
    "outlook", "amazon", "pea", "ais", "dsi", "ttb", "bbl", "ktb", "gsb", "scb", "messenger", "telegram"
}

# Hosts below an official domain where anybody can publish a page. The address says nothing about who wrote it.
USER_PUBLISHED_HOSTS = {"sites.google.com"}
# Hosts for shared forms and documents: normal in daily life, but not a statement by the brand that runs them
SHARED_DOCUMENT_HOSTS = {"docs.google.com", "forms.gle", "forms.office.com"}

_OPEN_HOST_PATTERN = re.compile(
    r"(?<![\w.-])(?:" + "|".join(re.escape(h) for h in sorted(USER_PUBLISHED_HOSTS | SHARED_DOCUMENT_HOSTS)) + r")(?![\w-])",
    re.IGNORECASE
)

_ALIAS_PATTERN_CACHE: Dict[Tuple[str, str], "re.Pattern[str]"] = {}


def aliases_for(brand_name: str) -> List[str]:
    """Returns every alias for a catalog brand: curated aliases plus the parts of its display name."""
    aliases = list(EXTRA_BRAND_ALIASES.get(brand_name, []))
    for part in re.split(r"[/(),]", brand_name):
        p = part.strip().lower()
        if len(p) >= 2 and p not in aliases:
            aliases.append(p)
    return aliases


def _alias_pattern(alias: str) -> "re.Pattern[str]":
    key = (alias, "p")
    if key not in _ALIAS_PATTERN_CACHE:
        if alias.isascii():
            body = re.escape(alias).replace(r"\ ", r"\s+")
            if alias in CASE_SENSITIVE_ALIASES:
                # Brand-style casing only: "Apple", "APPLE" (never lower-case "apple")
                variants = {alias.capitalize(), alias.upper(), alias.title()}
                body = "(?:" + "|".join(re.escape(v) for v in sorted(variants)) + ")"
                pat = re.compile(rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])")
            else:
                pat = re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])", re.IGNORECASE)
        else:
            # Thai and other unspaced scripts: plain substring
            pat = re.compile(re.escape(alias), re.IGNORECASE)
        _ALIAS_PATTERN_CACHE[key] = pat
    return _ALIAS_PATTERN_CACHE[key]


def find_brand_mention(brand_name: str, text: str) -> Optional[int]:
    """Returns the character position of the first mention of the brand in `text`, or None."""
    # 'sites.google.com' in a link does not mean that the message speaks for Google
    text = _OPEN_HOST_PATTERN.sub(lambda m: " " * len(m.group(0)), text)
    best: Optional[int] = None
    for alias in aliases_for(brand_name):
        m = _alias_pattern(alias).search(text)
        if m and (best is None or m.start() < best):
            best = m.start()
    return best


def match_brand_token(token_text: str, brand_names: List[str]) -> Optional[str]:
    """Returns the catalog brand a single OCR token/line names, if any."""
    for name in brand_names:
        if find_brand_mention(name, token_text) is not None:
            return name
    return None
