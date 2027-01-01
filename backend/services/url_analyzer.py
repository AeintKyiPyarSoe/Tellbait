"""
URL Parsing, Heuristics, Homoglyph Detection, and Threat Intelligence Subsystem.
Implements FR-URL-01 through FR-URL-08 and AC-URL-01 to AC-URL-05.

Everything in this module is offline string analysis, with one exception:
`safely_unshorten_url`, which (when enabled) asks a *known URL-shortener service*
where a short link points. It never contacts the destination site itself.
"""

import re
import math
import socket
import ipaddress
import unicodedata
import http.client
import urllib.parse
from typing import List, Dict, Any, Optional, Set, Tuple
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from backend.config import settings
from backend.database.models import ThreatIntelCacheModel
from backend.services.brand_aliases import SHARED_DOCUMENT_HOSTS, USER_PUBLISHED_HOSTS

# Suspicious TLDs frequently abused in rapid disposable phishing campaigns
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "fit", "work", "click", "buzz", "club", "cam", "vip",
    "gq", "ml", "cf", "ga", "loan", "stream", "racing", "download", "accountant",
    "online", "site", "icu", "rest", "space", "cc", "monster", "cfd", "sbs",
    "shop", "live", "lol", "quest", "cyou", "bond", "win", "bid", "date",
    "review", "country", "kim", "men", "party", "science", "link", "pw", "zip", "mov"
}

# Known link-shortener services (the real destination is hidden behind them)
URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "shorturl.asia", "lin.ee", "goo.gl", "buff.ly", "rebrand.ly",
    "tiny.cc", "t.ly", "s.id", "v.gd", "qrco.de", "me-qr.com", "short.io", "bl.ink", "lnkd.in"
}

# Free cloud hosting and developer platforms frequently abused for zero-day phishing sites
FREE_HOSTING_PLATFORMS = {
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "vercel.app",
    "github.io", "glitch.me", "wixsite.com", "000webhostapp.com", "weebly.com",
    "webflow.io", "netlify.app", "surge.sh", "onrender.com", "replit.app",
    "blogspot.com", "herokuapp.com", "r2.dev", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "duckdns.org", "wordpress.com", "godaddysites.com"
}

# Two-level public suffixes, so 'scb.co.th' is understood as registrable domain 'scb.co.th'
# rather than 'co.th'. (A compact offline subset of the Public Suffix List.)
MULTI_PART_SUFFIXES = {
    "co.th", "go.th", "or.th", "in.th", "ac.th", "mi.th", "net.th",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.sg", "com.my", "com.ph", "com.vn", "com.hk", "com.tw", "com.br", "com.mx",
    "com.ar", "com.tr", "com.sa", "com.eg", "com.ng", "com.pk", "com.bd", "com.kh", "com.mm",
    "co.id", "co.kr", "co.in", "co.nz", "co.za", "co.il", "co.ke",
    "or.id", "go.id", "or.kr", "go.kr", "net.in", "org.in", "gov.in"
}

# TLDs accepted for links written without 'http://' or 'www.' (e.g. "bit.ly/abc")
_BARE_TLDS = (
    "com|org|net|info|biz|gov|edu|app|dev|io|me|co|us|uk|th|cc|tv|ly|gd|gl|ee|at|to|ai|id|in|"
    "cn|jp|kr|sg|my|vn|ph|hk|tw|au|nz|de|fr|es|it|nl|ru|br|mx|ca|eu|asia|pro|"
    "xyz|top|tk|fit|work|click|buzz|club|cam|vip|gq|ml|cf|ga|loan|stream|download|"
    "online|site|icu|rest|space|monster|cfd|sbs|shop|live|lol|quest|cyou|bond|win|bid|"
    "link|pw|zip|mov|store|tech|website|cloud|digital|finance|money|support|help|page|today|life|world"
)

# Comprehensive URL detection regex (scheme/www links, plus bare domains on common TLDs).
# Label lengths are bounded as in DNS (63 characters), which also keeps matching time linear.
_LABEL_CHARS = r"a-z0-9\-\u0080-\uffff"
URL_REGEX = re.compile(
    r"(?:https?://|www\.)[a-z0-9\-\.\u0080-\uffff@:%_\+~#=]+(?:/[^\s<>\"']*)?|"
    r"(?<![@\w\.\-])[a-z0-9\u0080-\uffff][" + _LABEL_CHARS + r"]{0,62}(?:\.[" + _LABEL_CHARS + r"]{1,63}){0,8}"
    r"\.(?:" + _BARE_TLDS + r")(?![a-z0-9\-])(?:@[a-z0-9\-\.]{1,253}(?=/))?(?::\d+)?(?:/[^\s<>\"']*)?",
    re.IGNORECASE
)

_EMAIL_ADDRESS_RE = re.compile(r"(?<![\w/:.])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}(?![\w.-]|/)")

# TLDs that are also everyday words. "Confirm your payment.In case..." is a missing space after a
# full stop, not a link to 'payment.in'.
_WORD_TLDS = {
    "in", "it", "to", "at", "me", "us", "es", "my", "no", "is", "so", "be", "app", "info", "pro", "work",
    "click", "club", "live", "link", "date", "win", "bid", "store", "help", "page", "today", "life",
    "world", "money", "support", "online", "site", "rest", "space", "shop", "top", "fit", "cloud",
    "finance", "digital", "download", "review", "bond", "quest", "website", "tech"
}


def _is_missing_space(candidate: str) -> bool:
    """True for two sentences run together ('payment.In'): word, full stop, Capitalised word."""
    before, _, last = candidate.rpartition(".")
    return (
        last.lower() in _WORD_TLDS and last[:1].isupper() and (len(last) == 1 or last[1:].islower())
        and before.isalpha() and before[-1:].islower()
    )

FILE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".webp", ".pdf", ".exe", ".gif", ".txt", ".doc", ".docx", ".zip", ".apk", ".py", ".js", ".html", ".csv", ".xlsx")

# Cyrillic / Greek letters that are visually identical to Latin letters
CONFUSABLE_CHARS = {
    # Cyrillic
    'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'ѕ': 's', 'ԁ': 'd',
    'і': 'i', 'ј': 'j', 'һ': 'h', 'ԛ': 'q', 'у': 'y', 'х': 'x', 'ѡ': 'w',
    'к': 'k', 'м': 'm', 'т': 't', 'в': 'b', 'н': 'h', 'г': 'r', 'ӏ': 'l', 'ё': 'e',
    # Greek
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'ε': 'e', 'χ': 'x',
    # Latin lookalikes
    'ı': 'i', 'ɑ': 'a', 'ɡ': 'g', 'ⅼ': 'l', 'ǀ': 'l'
}
# Backward-compatible name
CYRILLIC_LOOKALIKES = CONFUSABLE_CHARS

# Digit / symbol substitutions used in typosquatting ("paypa1", "micros0ft")
_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"})

# Words that make a throw-away domain look like an official service portal
DECEPTIVE_DOMAIN_KEYWORDS = {
    "login", "signin", "verify", "verification", "secure", "security", "account", "update",
    "billing", "payment", "support", "helpdesk", "wallet", "refund", "redelivery", "tracking",
    "track", "claim", "bonus", "reward", "unlock", "confirm", "auth", "recover", "appeal", "alert"
}


def _build_brand_index() -> Tuple[Set[str], Dict[str, str]]:
    """
    Builds (official_domains, keyword -> brand name) from the authoritative brand seed list.
    Keywords are the registrable labels of official domains plus the aliases used by the brand matcher.
    """
    from backend.database.seed import COMPREHENSIVE_BRANDS
    from backend.services.brand_aliases import EXTRA_BRAND_ALIASES

    official: Set[str] = set()
    keywords: Dict[str, str] = {}
    for brand in COMPREHENSIVE_BRANDS:
        for dom in brand["domains"]:
            dom = dom.lower()
            official.add(dom)
            label = _registrable_parts(dom)[1]
            if len(label) >= 3 and label not in _GENERIC_BRAND_LABELS:
                keywords.setdefault(label, brand["name"])
        for alias in EXTRA_BRAND_ALIASES.get(brand["name"], []):
            compact = re.sub(r"[^a-z0-9]", "", alias.lower())
            if len(compact) >= 5 and alias.isascii() and compact not in _GENERIC_BRAND_LABELS:
                keywords.setdefault(compact, brand["name"])
    return official, keywords


def _registrable_parts(host: str) -> Tuple[str, str, str, List[str]]:
    """Splits a hostname into (registrable_domain, registrable_label, public_suffix, subdomain_labels)."""
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host, host, "", []
    suffix_len = 2 if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES else 1
    suffix = ".".join(parts[-suffix_len:])
    label = parts[-suffix_len - 1]
    return f"{label}.{suffix}", label, suffix, parts[:-suffix_len - 1]


def registrable_domain(host: str) -> str:
    """'mail.shop.co.th' -> 'shop.co.th': the part of a hostname that somebody has registered."""
    return _registrable_parts(host.lower().rstrip("."))[0]


_OFFICIAL_DOMAINS: Optional[Set[str]] = None
_BRAND_KEYWORDS: Optional[Dict[str, str]] = None


def _brand_index() -> Tuple[Set[str], Dict[str, str]]:
    global _OFFICIAL_DOMAINS, _BRAND_KEYWORDS
    if _OFFICIAL_DOMAINS is None or _BRAND_KEYWORDS is None:
        _OFFICIAL_DOMAINS, _BRAND_KEYWORDS = _build_brand_index()
    return _OFFICIAL_DOMAINS, _BRAND_KEYWORDS


def is_official_domain(host: str) -> bool:
    """
    True when the host is, or is a subdomain of, an official domain in the brand catalog. Hosts where
    anybody can publish (sites.google.com, docs.google.com) are not, although their parent domain is.
    """
    official, _ = _brand_index()
    host = host.lower().rstrip(".")
    if host in USER_PUBLISHED_HOSTS or host in SHARED_DOCUMENT_HOSTS:
        return False
    return any(host == d or host.endswith("." + d) for d in official)


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy of domain label to identify machine-generated DGA / randomized domains."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    length = len(text)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def looks_machine_generated(label: str) -> bool:
    """
    Flags randomised labels such as 'w8x9z4k2p1m0a'. Entropy alone is not enough: ordinary
    word-based names ('stackoverflow', 'winner-rewards') also have high entropy, so the label
    must additionally look unpronounceable (many digits mixed in, or almost no vowels).
    """
    compact = label.replace("-", "")
    if len(compact) < 8 or calculate_shannon_entropy(compact) < 3.0:
        return False
    letters = [c for c in compact if c.isalpha()]
    digits = sum(c.isdigit() for c in compact)
    vowels = sum(c in "aeiou" for c in letters)
    digit_ratio = digits / len(compact)
    vowel_ratio = (vowels / len(letters)) if letters else 0.0
    switches = sum(1 for a, b in zip(compact, compact[1:]) if a.isdigit() != b.isdigit())
    return (digit_ratio >= 0.25 and switches >= 3) or (len(letters) >= 8 and vowel_ratio < 0.15)


def _ip_is_public(ip: ipaddress._BaseAddress) -> bool:
    """Only globally routable unicast addresses are considered safe to contact."""
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or
        ip.is_reserved or ip.is_unspecified
    )


def _resolve_public_ips(hostname: str) -> List[str]:
    """Resolves a hostname and returns its addresses only if *every* address is public."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except Exception:
        return []
    addresses = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return []
        if not _ip_is_public(ip):
            return []
        addresses.append(str(ip))
    return addresses


def is_private_ip(hostname: str) -> bool:
    """
    SSRF Guard: True when the hostname is, or resolves to, a loopback / private / link-local /
    reserved address. Hostnames that do not resolve at all are treated as unsafe (fail closed).
    """
    try:
        literal = ipaddress.ip_address(hostname.strip("[]"))
        return not _ip_is_public(literal)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except Exception:
        return True
    if not infos:
        return True
    for info in infos:
        try:
            if not _ip_is_public(ipaddress.ip_address(info[4][0].split("%")[0])):
                return True
        except ValueError:
            return True
    return False


def _shortener_host(hostname: Optional[str]) -> Optional[str]:
    if not hostname:
        return None
    host = hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host if host in URL_SHORTENERS else None


def safely_unshorten_url(url: str, timeout: Optional[float] = None) -> Optional[str]:
    """
    Reveals where a short link points by asking the shortener service for its redirect target.

    Safety properties:
      * Only hosts in URL_SHORTENERS are ever contacted. The destination site (which may be
        attacker-controlled) is never requested, so the user's IP address is not exposed to it
        and no one-time link is "clicked".
      * HTTPS on the default port only; redirects are read from the Location header, never followed
        automatically; at most 3 shortener hops.
      * The connection is made to an address that was verified to be public (prevents SSRF and
        DNS-rebinding to localhost / LAN services).
      * HEAD request, no cookies, no credentials, small timeout.
    """
    if not settings.ENABLE_URL_UNSHORTENING:
        return None
    timeout = timeout or settings.THREAT_INTEL_TIMEOUT_SECONDS
    try:
        current = url.strip()
        if not re.match(r"^https?://", current, re.IGNORECASE):
            current = "https://" + current
        original = current

        for _ in range(3):
            parsed = urllib.parse.urlsplit(current)
            host = _shortener_host(parsed.hostname)
            if parsed.scheme.lower() not in ("http", "https") or not host:
                break
            if parsed.username or parsed.password or parsed.port not in (None, 80, 443):
                return None
            addresses = _resolve_public_ips(parsed.hostname)
            if not addresses:
                return None

            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            # Connect to the vetted IP, but present the real hostname for TLS (SNI + certificate check)
            conn = _PinnedHTTPSConnection(parsed.hostname, addresses[0], timeout=timeout)
            try:
                conn.request("HEAD", path, headers={"User-Agent": "Tellbait-LinkCheck/1.0", "Accept": "*/*"})
                resp = conn.getresponse()
                location = resp.getheader("Location")
                status = resp.status
            finally:
                conn.close()

            if status not in (301, 302, 303, 307, 308) or not location:
                break
            nxt = urllib.parse.urljoin(current, location.strip())
            if urllib.parse.urlsplit(nxt).scheme.lower() not in ("http", "https"):
                return None
            current = nxt[:2048]

        return current if current != original else None
    except Exception:
        return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that dials a pre-validated IP while verifying the certificate for the hostname."""

    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, 443, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def is_url_truncated(raw_url: str) -> bool:
    """Checks if the URL appears visually clipped or truncated with ellipses on screen."""
    return bool(re.search(r"(\.\.\.|…|--+)$", raw_url.strip()))


def to_ascii_skeleton(domain: str) -> str:
    """Maps visually confusable characters to the Latin letters they imitate ('pаypal' -> 'paypal')."""
    out = []
    for ch in domain.lower():
        if ch in CONFUSABLE_CHARS:
            out.append(CONFUSABLE_CHARS[ch])
        else:
            decomposed = unicodedata.normalize("NFKD", ch)
            out.append("".join(c for c in decomposed if not unicodedata.combining(c)))
    return "".join(out)


def is_homoglyph_attack(domain: str) -> bool:
    """
    Detects Unicode lookalike substitution or Punycode (FR-URL-03):
      * any Punycode ('xn--') label,
      * any known confusable Cyrillic/Greek character,
      * any label that mixes ASCII letters with non-ASCII letters.
    """
    dom = domain.lower()
    if "xn--" in dom:
        return True
    if any(ch in CONFUSABLE_CHARS for ch in dom):
        return True
    for label in dom.split("."):
        has_ascii = any("a" <= c <= "z" for c in label)
        has_other = any(ord(c) > 127 and c.isalpha() for c in label)
        if has_ascii and has_other:
            return True
    return False


def is_ip_address(host: str) -> bool:
    """Checks if hostname is an IPv4 or IPv6 address, including decimal/hex-encoded IPv4 (FR-URL-04)."""
    h = host.strip()
    if h.startswith("["):
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:
        h = h.split(":")[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Obfuscated forms: http://3232235777/ or http://0xC0A80101/
    return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", h, re.IGNORECASE))


def edit_distance_at_most_one(a: str, b: str) -> bool:
    """True if a and b differ by at most one insertion, deletion, substitution or adjacent swap."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def find_lookalike_brand(host: str) -> Optional[str]:
    """
    Returns the brand a non-official hostname is imitating, if any. Catches:
      * the brand name embedded in the domain or a subdomain ('paypal-security.com', 'apple.com.evil.net')
      * digit/symbol swaps ('paypa1.com', 'micros0ft-support.com')
      * Unicode lookalikes ('pаypal.com' with Cyrillic 'а')
      * one-character typos of longer brand names ('netfilx.com', 'gooogle.com')
    """
    if is_official_domain(host) or host in USER_PUBLISHED_HOSTS or host in SHARED_DOCUMENT_HOSTS:
        return None
    _, keywords = _brand_index()
    skeleton = to_ascii_skeleton(host)

    raw_tokens = [t for t in re.split(r"[.\-_]", skeleton) if t]
    deleet_tokens = [t.translate(_LEET_MAP) for t in raw_tokens]
    all_tokens = set(raw_tokens) | set(deleet_tokens)

    for kw, brand in keywords.items():
        # 1. Whole token equals the brand keyword (after undoing digit swaps): 'paypal-login', 'paypa1'
        if kw in all_tokens:
            return brand
        if len(kw) < 5:
            continue
        for tok in all_tokens:
            if tok in _LOOKALIKE_FALSE_FRIENDS:
                continue
            # 2. Brand glued to other words: 'applesupport', 'securepaypal'. A brand that is also an
            #    everyday word needs a service-like companion: 'appleidverify', but not 'applebees'.
            if len(tok) > len(kw) and (tok.startswith(kw) or (len(kw) >= 6 and kw in tok)):
                if kw not in _EVERYDAY_BRAND_WORDS or _GLUE_PATTERN.fullmatch(tok.replace(kw, "", 1)):
                    return brand
            # 3. One-character typo of a longer brand name: 'netfilx', 'paypai'
            if len(kw) >= 6 and abs(len(tok) - len(kw)) <= 1 and tok[0] == kw[0] and edit_distance_at_most_one(tok, kw):
                return brand
    return None


# Ordinary words that are one edit away from, or start with, a brand keyword
_LOOKALIKE_FALSE_FRIENDS = {"shoppe", "shopper", "shoppers", "chaser", "applet", "applets", "amazonas", "amazonia", "googled"}

# Brands whose name is an ordinary word (or the start of one), and the words that turn it into a lure
_EVERYDAY_BRAND_WORDS = {"apple", "chase", "amazon", "steam", "norton", "kerry", "citi"}
_GLUE_PATTERN = re.compile(
    r"(?:" + "|".join(sorted(DECEPTIVE_DOMAIN_KEYWORDS | {
        "id", "ids", "support", "service", "services", "store", "shop", "pay", "help", "care", "team", "center", "centre",
        "mail", "email", "bank", "banking", "card", "cards", "cloud", "icloud", "app", "apps", "online", "web", "site", "official",
        "customer", "client", "user", "member", "prime", "video", "music", "gift", "gifts", "free", "promo", "deal", "deals",
        "order", "orders", "delivery", "invoice", "renew", "renewal", "subscription", "suspended", "locked", "limited",
        "find", "iphone", "device", "desk", "tech", "info", "notice", "notification", "job", "jobs", "crypto", "invest",
        "trade", "th", "us", "uk", "usa", "com", "net", "my", "the", "your", "and", "in", "on", "go", "now", "new", "x"
    }, key=len, reverse=True)) + r"|\d){1,12}"
)



def is_service_word(word: str) -> bool:
    """True for words such as 'support', 'security' or 'billing' that any company may add to its name."""
    return bool(_GLUE_PATTERN.fullmatch(word))


# Official-domain labels that are everyday words; never used as brand keywords on their own
_GENERIC_BRAND_LABELS = {"live", "office", "line", "true", "meta", "cash", "express", "police", "outlook", "prime", "steam", "disney", "goo", "aka", "bing", "threads"}


_DEFANGED_SCHEME = re.compile(r"(?<![a-z0-9])hxxp(?=s?(?::|\[:\])//)", re.IGNORECASE)


def refang(text: str) -> str:
    """Undoes the usual ways of breaking a link on purpose: 'hxxps://evil[.]com' -> 'https://evil.com'."""
    text = _DEFANGED_SCHEME.sub("http", text).replace("[:]//", "://")
    return text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")


def parse_url_components(raw_url: str) -> Dict[str, Any]:
    """Parses URL into root domain, public suffix, subdomains, and structural properties."""
    cleaned = refang(raw_url.strip())
    url_to_parse = cleaned if re.match(r"^https?://", cleaned, re.IGNORECASE) else "https://" + cleaned

    scheme = "https"
    has_userinfo = False
    try:
        parsed = urllib.parse.urlsplit(url_to_parse)
        scheme = (parsed.scheme or "https").lower()
        netloc = (parsed.hostname or "").lower().rstrip(".")
        # 'https://paypal.com@evil.com' really goes to evil.com
        has_userinfo = "@" in parsed.netloc
    except Exception:
        netloc = ""
    if not netloc:
        netloc = re.sub(r"^https?://", "", cleaned.lower()).split("/")[0].split("@")[-1].split(":")[0]

    is_ip = is_ip_address(netloc)
    if is_ip:
        root_domain, label, tld, subdomains = netloc, netloc, "", []
    else:
        root_domain, label, tld, subdomains = _registrable_parts(netloc)

    last_label = tld.split(".")[-1] if tld else ""
    official = (not is_ip) and is_official_domain(netloc)
    is_homoglyph = (not is_ip) and is_homoglyph_attack(netloc)
    is_suspicious_tld = last_label in SUSPICIOUS_TLDS
    is_shortener = _shortener_host(netloc) is not None

    lookalike_brand = None if (is_ip or official or is_shortener) else find_lookalike_brand(netloc)

    # Brand keyword sitting in a *subdomain* of an unrelated domain (paypal.com.verify-billing.xyz)
    has_brand_in_subdomain = False
    if lookalike_brand and subdomains:
        _, keywords = _brand_index()
        sub_tokens = [t.translate(_LEET_MAP) for t in re.split(r"[.\-_]", to_ascii_skeleton(".".join(subdomains))) if t]
        has_brand_in_subdomain = any(t in keywords for t in sub_tokens)

    entropy = calculate_shannon_entropy(label)
    is_high_entropy = (not is_ip) and (not official) and looks_machine_generated(label)

    is_free_hosting = netloc in USER_PUBLISHED_HOSTS or any(netloc.endswith("." + fh) for fh in FREE_HOSTING_PLATFORMS)
    is_shared_document = netloc in SHARED_DOCUMENT_HOSTS

    label_tokens = set(re.split(r"[\-_\d]+", to_ascii_skeleton(label)))
    has_deceptive_keywords = (
        not official and not is_ip and not is_shortener and
        ("-" in label or len(subdomains) >= 2 or is_free_hosting) and
        bool(label_tokens & DECEPTIVE_DOMAIN_KEYWORDS or
             (is_free_hosting and set(re.split(r"[.\-_\d]+", ".".join(subdomains))) & DECEPTIVE_DOMAIN_KEYWORDS))
    )

    truncated = is_url_truncated(raw_url)

    # Resolve URL shorteners (only the shortener service is contacted, never the destination)
    unshortened_url = None
    unshortened_domain = None
    destination: Dict[str, Any] = {}
    if is_shortener:
        unshortened_url = safely_unshorten_url(cleaned)
        if unshortened_url:
            try:
                dest_host = (urllib.parse.urlsplit(unshortened_url).hostname or "").lower()
                if dest_host and _shortener_host(dest_host) is None:
                    destination = parse_url_components(unshortened_url)
                    unshortened_domain = destination["root_domain"]
                elif dest_host:
                    unshortened_domain = dest_host
            except Exception:
                unshortened_domain = None

    return {
        "full_url": raw_url,
        "scheme": scheme,
        "netloc": netloc,
        "root_domain": root_domain,
        "public_suffix": tld,
        "subdomain_depth": len(subdomains),
        "subdomains": subdomains,
        "is_official_domain": official,
        "is_ip_host": is_ip,
        "is_homoglyph": is_homoglyph,
        "is_suspicious_tld": is_suspicious_tld,
        "is_shortener": is_shortener,
        "has_brand_in_subdomain": has_brand_in_subdomain,
        "lookalike_brand": lookalike_brand,
        "has_userinfo": has_userinfo,
        "has_deceptive_keywords": has_deceptive_keywords,
        "is_high_entropy": is_high_entropy,
        "entropy": entropy,
        "is_free_hosting": is_free_hosting,
        "is_shared_document": is_shared_document,
        "is_truncated": truncated,
        "unshortened_url": unshortened_url,
        "unshortened_domain": unshortened_domain,
        "destination": destination
    }


_SUSPICION_FLAGS = (
    "is_suspicious_tld", "is_homoglyph", "is_ip_host", "has_brand_in_subdomain",
    "is_high_entropy", "is_free_hosting", "has_userinfo", "has_deceptive_keywords"
)


def extract_urls(text_content: str) -> List[str]:
    """Extracts link-like strings from free text (scheme links, www links and bare domains)."""
    found: List[str] = []
    seen = set()
    # Ordinary e-mail addresses are not links ('contact.us@company.com' must not yield 'contact.us').
    # An '@' followed by a path ('venmo.com@evil.link/claim') is a disguised link and is kept.
    text_content = _EMAIL_ADDRESS_RE.sub(" ", refang(text_content or ""))
    for m in URL_REGEX.finditer(text_content):
        cleaned = m.group(0).strip(".,;:!?()[]{}<>\"'\r\n ")
        if len(cleaned) <= 4 or "." not in cleaned:
            continue
        lowered = cleaned.lower()
        has_scheme = lowered.startswith(("http://", "https://", "www."))
        # Skip file names such as 'invoice.pdf' or 'photo.png'
        if not has_scheme and "/" not in lowered and lowered.endswith(FILE_EXTENSIONS):
            continue
        if not has_scheme and "/" not in cleaned and _is_missing_space(cleaned):
            continue
        # Skip version numbers / decimals ("v1.2.co" is unlikely, "3.50" has no letters)
        if not re.search(r"[a-z\u0080-￿]", lowered.split("/")[0]):
            if not is_ip_address(re.sub(r"^https?://", "", lowered).split("/")[0]):
                continue
        if cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def locate_urls(
    url_results: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
    qr_detections: List[Dict[str, Any]]
) -> None:
    """
    Adds the on-screen position ('box') of every analyzed link, so findings about a link can be
    highlighted (FR-XAI-01). QR links point at the QR code; text links at their part of the line.
    """
    for u in url_results:
        raw = u["full_url"]
        if u.get("source_type") == "QR_CODE":
            u["box"] = next((q.get("box") for q in qr_detections if (q.get("payload") or "").strip()[:2048] == raw), None)
            continue
        for line in ocr_lines or []:
            text, box = refang(line.get("text") or ""), line.get("box")
            at = text.find(raw)
            if at < 0 or not box:
                continue
            per_char = (box["xmax"] - box["xmin"]) / max(1, len(text))
            slack = 2 * per_char if len(raw) < len(text) else 0.0  # letters differ in width
            u["box"] = {
                "xmin": round(max(box["xmin"], box["xmin"] + at * per_char - slack), 4),
                "ymin": box["ymin"],
                "xmax": round(min(box["xmax"], box["xmin"] + (at + len(raw)) * per_char + slack), 4),
                "ymax": box["ymax"]
            }
            break


def analyze_extracted_urls(
    text_content: str,
    qr_payloads: List[str],
    db: Optional[Session] = None
) -> List[Dict[str, Any]]:
    """
    Extracts and evaluates URLs from OCR text and QR payloads with heuristics and threat checks.
    """
    candidates: List[Dict[str, str]] = [{"raw": u, "source": "OCR_TEXT"} for u in extract_urls(text_content)]

    for qr in qr_payloads:
        qr_clean = (qr or "").strip()
        if re.match(r"^https?://", qr_clean, re.IGNORECASE) or (re.fullmatch(r"[^\s:]+\.[^\s:]{2,}", qr_clean) and len(qr_clean) > 4):
            candidates.append({"raw": qr_clean[:2048], "source": "QR_CODE"})

    seen = set()
    unique_urls = []
    for item in candidates:
        if item["raw"] not in seen:
            seen.add(item["raw"])
            unique_urls.append(item)
    unique_urls = unique_urls[:settings.MAX_URLS_PER_SCAN]

    analyzed_results = []
    now = datetime.now(timezone.utc)
    for item in unique_urls:
        props = parse_url_components(item["raw"])
        dest = props.get("destination") or {}

        threat_status = "CLEAN"
        threat_score = 0

        # Threat Intelligence Cache lookup (FR-URL-06 / AC-URL-03)
        cached = None
        if db is not None:
            targets = {props["root_domain"], props["netloc"], item["raw"]}
            if dest:
                targets.update({dest.get("root_domain"), dest.get("netloc")})
            targets.discard(None)
            targets.discard("")
            cached = db.query(ThreatIntelCacheModel).filter(
                ThreatIntelCacheModel.domain_or_url.in_(list(targets)),
                ThreatIntelCacheModel.expires_at > now
            ).order_by(ThreatIntelCacheModel.threat_score.desc()).first()

        if cached and cached.reputation_status in ("MALICIOUS", "SUSPICIOUS"):
            threat_status = cached.reputation_status
            threat_score = cached.threat_score
        elif props["lookalike_brand"] or any(props[f] for f in _SUSPICION_FLAGS) or \
                dest.get("lookalike_brand") or any(dest.get(f) for f in _SUSPICION_FLAGS):
            threat_status = "SUSPICIOUS"
            threat_score = 75

        analyzed_results.append({
            "full_url": item["raw"],
            "scheme": props["scheme"],
            "root_domain": props["root_domain"],
            "netloc": props["netloc"],
            "public_suffix": props["public_suffix"],
            "subdomain_depth": props["subdomain_depth"],
            "is_official_domain": props["is_official_domain"],
            "is_homoglyph": props["is_homoglyph"],
            "is_ip_host": props["is_ip_host"],
            "is_suspicious_tld": props["is_suspicious_tld"],
            "is_shortener": props["is_shortener"],
            "has_brand_in_subdomain": props["has_brand_in_subdomain"],
            "lookalike_brand": props["lookalike_brand"],
            "has_userinfo": props["has_userinfo"],
            "has_deceptive_keywords": props["has_deceptive_keywords"],
            "is_high_entropy": props["is_high_entropy"],
            "entropy": props["entropy"],
            "is_free_hosting": props["is_free_hosting"],
            "is_shared_document": props["is_shared_document"],
            "is_truncated": props["is_truncated"],
            "unshortened_url": props["unshortened_url"],
            "unshortened_domain": props["unshortened_domain"],
            "destination": dest,
            "source_type": item["source"],
            "threat_status": threat_status,
            "threat_score": threat_score
        })

    return analyzed_results
