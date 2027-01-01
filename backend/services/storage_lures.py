"""
Recognises the fake cloud-storage notice: "your storage is full, we could not renew your subscription, your
photos will be deleted, review billing". Each part also occurs in genuine notices, so one part alone weighs
little; it is the combination that gives the message away.
"""

import re
from typing import Dict, List, Set

# A gap inside one sentence. It may cross a line end, because a screenshot splits sentences over lines.
_GAP = r"[^.!?。！？]{0,60}?"

# '© 2026 Cloud Storage': not the name of a company. Text recognition often misses the sign, so the year is enough
# when "all rights reserved" follows.
NAMELESS_COPYRIGHT = (
    r"(?i)(?:(?:©|\(c\)|copyright)\s{0,3}(?:20\d\d)?\s{0,3}NAME\b|\b20\d\d\s{1,3}NAME\b[.,]?\s{1,3}all\s+rights)"
).replace("NAME", r"(?:the\s+)?(?:(?:cloud|online|photo)\s+(?:storage|service|drive|backup)|e-?mail\s+service|customer\s+service|subscription\s+service)s?")
# 'Expiration date: see account': an order confirmation that confirms nothing
VAGUE_ORDER = r"(?i)\b(?:expir(?:y|ation)|renewal|billing|payment)\s+date\s{0,3}:?\s{0,3}see\s+(?:your\s+)?account\b"

_CUES: Dict[str, List[str]] = {
    # Your photos / files will be lost
    "data_loss": [
        r"(?i)\b(?:photos?|videos?|pictures|files?|data|memories|documents|back-?ups?|e-?mails?)\b" + _GAP +
        r"\b(?:at\s+risk|(?:will|may|could|going\s+to|about\s+to)\s+be\s+(?:permanently\s+)?(?:deleted|erased|removed|lost|wiped)"
        r"|permanent(?:ly)?\s+(?:deletion|deleted|erased|removed|lost|loss)|scheduled\s+for\s+deletion)\b",
        r"(?i)\b(?:delete|erase|remove|lose)\s+(?:all\s+)?(?:of\s+)?your\s+(?:photos|videos|files|data|memories|documents|back-?ups?)\b",
        r"(?:รูปภาพ|รูปถ่าย|ภาพถ่าย|วิดีโอ|ไฟล์|ข้อมูล)[^.!?\n]{0,40}?(?:จะถูกลบ|ถูกลบถาวร|ลบอย่างถาวร|จะสูญหาย)",
        r"(?i)\b(?:fotos|videos|archivos|datos)\b" + _GAP + r"\b(?:ser[áa]n?\s+eliminad[oa]s|se\s+eliminar[áa]n)\b",
        r"(?i)\b(?:photos|vidéos|fichiers|données)\b" + _GAP + r"\bseront\s+(?:définitivement\s+)?(?:supprimé|effacé|perdu)e?s\b",
        r"(?i)\b(?:fotos|videos|dateien|daten)\b" + _GAP + r"\b(?:endgültig\s+)?gelöscht\b",
        r"(?:照片|视频|文件|数据)[^。！？\n]{0,20}(?:将被|会被)(?:永久)?删除|(?:写真|動画|ファイル|データ)[^。！？\n]{0,20}(?:削除され|失われ)",
    ],
    # The renewal or payment of a subscription failed
    "renewal_failed": [
        r"(?i)\b(?:could\s*n[o'’`]?t|couldn[o'’`]?t|could\s+not|unable\s+to|failed\s+to|were\s+not\s+able\s+to)\s+(?:be\s+)?(?:renew|process|charge|complete)"
        r"(?:ed)?\b" + _GAP + r"\b(?:subscription|storage|plan|membership|payment)\b",
        r"(?i)\b(?:subscription|storage\s+plan|membership|renewal)\b[^.!?\n]{0,40}?(?:\b(?:could\s+not\s+be\s+renewed|couldn['’]?t\s+be\s+renewed|"
        r"(?:was\s+|has\s+)?not\s+(?:been\s+)?renewed|(?:has\s+)?failed|has\s+(?:expired|lapsed))\b|\bcould\s+no?t?\s?(?:\.{2,}|…))",
        r"(?i)\bstatus\s*:?\s*(?:subscription\s+)?(?:failed|not\s+renewed|renewal\s+failed|payment\s+failed)\b",
        r"(?:ต่ออายุ|ชำระเงิน)[^.!?\n]{0,30}?(?:ไม่สำเร็จ|ล้มเหลว|ไม่ได้)",
        r"(?i)\bno\s+(?:pudimos|hemos\s+podido)\s+renovar\b|\bn['’]avons\s+pas\s+pu\s+renouveler\b|\bkonnte[n]?\b" + _GAP + r"\bnicht\s+verlänger[nt]\b",
        r"(?:续订失败|无法续订|更新できませんでした)",
    ],
    # The storage is full
    "storage_full": [
        r"(?i)\b(?:storage|mailbox|inbox|drive|cloud)\b(?:\s+(?:space|plan))?\s+(?:is\s+|has\s+)?(?:now\s+|almost\s+|nearly\s+|completely\s+|\d{2,3}\s?%\s+)?full\b",
        r"(?i)\b(?:storage|mailbox|e-?mail|inbox)\s+(?:limit|quota|space)\s+(?:has\s+been\s+|was\s+|is\s+)?(?:reached|exceeded|used\s+up)\b|\b(?:out\s+of|ran\s+out\s+of)\s+(?:cloud\s+)?storage\b",
        r"พื้นที่(?:เก็บข้อมูล|จัดเก็บ(?:ข้อมูล)?)?[^.!?\n]{0,30}?(?:ใกล้เต็ม|เต็ม)",
        r"(?i)\balmacenamiento\b[^.!?\n]{0,30}?\blleno\b|\bstockage\b[^.!?\n]{0,30}?\b(?:plein|saturé)\b|\bspeicher(?:platz)?\b[^.!?\n]{0,30}?\bvoll\b",
        r"(?:存储空间|云空间)[^。！？\n]{0,10}(?:已满|不足)|ストレージ[^。！？\n]{0,15}(?:いっぱい|不足)",
    ],
    # You are sent to a billing page
    "billing_review": [
        r"(?i)\breview\s+(?:your\s+)?(?:subscription\s+(?:and|&)\s+)?(?:billing|payment|account)\s*(?:information|info|details|method|and\b|&|now)",
        r"(?i)\b(?:update|renew|fix)\s+(?:your\s+)?(?:billing|payment|subscription|storage)\b",
        r"(?:ตรวจสอบ|อัปเดต|ปรับปรุง|แก้ไข)(?:ข้อมูล)?(?:การ)?(?:เรียกเก็บเงิน|ชำระเงิน)",
    ],
    # Nobody signs the message: the "company" is called Cloud Storage
    "nameless_provider": [
        NAMELESS_COPYRIGHT,
        r"(?im)^\s*cloud\s?[:;|·._]\s?(?:storage|service|drive|backup)\s*$",  # a name split up to slip past filters
        r"(?i)\bproduct\s*:?\s*cloud\s+(?:storage|service|drive|backup)\b",
        r"(?i)\b(?:the\s+)?cloud\s+(?:storage|service|drive|backup)\s+(?:team|support|department)\b",
    ],
}
_COMPILED = {cue: [re.compile(p) for p in patterns] for cue, patterns in _CUES.items()}

_UNITS = {"mb": 1, "gb": 1024, "tb": 1024 * 1024}
_SIZE = r"(\d{1,4}(?:[.,]\d{1,2})?)\s?(MB|GB|TB)"
_USED_RE = re.compile(_SIZE + r"\s{0,3}(?:/|of|out\s+of|จาก|von|de|sur)\s{0,3}" + _SIZE, re.IGNORECASE)
_PLAN_RE = re.compile(r"subscription\s+plan\s*:?\s*" + _SIZE, re.IGNORECASE)


def _megabytes(number: str, unit: str) -> float:
    return float(number.replace(",", ".")) * _UNITS[unit.lower()]


def storage_cues(text: str) -> Set[str]:
    """Names of the parts of a fake cloud-storage notice that occur in the text."""
    cues = {cue for cue, patterns in _COMPILED.items() if any(p.search(text) for p in patterns)}
    used = _USED_RE.search(text)
    if used:
        total = _megabytes(used.group(3), used.group(4))
        if total and _megabytes(used.group(1), used.group(2)) >= 0.9 * total:
            cues.add("storage_full")
        plan = _PLAN_RE.search(text)
        if plan and _megabytes(plan.group(1), plan.group(2)) != total:
            cues.add("contradicting_sizes")
    return cues


def storage_lure_weight(cues: Set[str]) -> int:
    """
    Points for the combination. Being sent to a billing page or a full storage alone is ordinary; a nameless
    provider or sizes that contradict each other only count next to one of the real claims.
    """
    claims = cues & {"data_loss", "renewal_failed", "storage_full"}
    if not claims:
        return 0
    if len(cues) >= 3:
        return 55
    if len(cues) == 2 and ("data_loss" in claims or len(claims) == 2 or "billing_review" not in cues):
        return 35
    if len(cues) == 2:
        return 20  # "we could not renew it, please update your card" is what a genuine service writes
    return 20 if "data_loss" in claims else 10
