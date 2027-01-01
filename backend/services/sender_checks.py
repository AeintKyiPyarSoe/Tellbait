"""
Checks the sender details of an e-mail: the From / To / Sent-by lines that a mail app shows above a message,
and the greeting. They work on plain text, so on a pasted message as well as on a screenshot.

What they look for was learned from spam: sender addresses at domains that cannot exist, a sender who calls
itself "Trusted Sender", and mail that uses the reader's own name or address as the name of the sender.
"""

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

from backend.services.domain_endings import REAL_DOMAIN_ENDINGS
from backend.services.url_analyzer import (
    CONFUSABLE_CHARS, FILE_EXTENSIONS, MULTI_PART_SUFFIXES, edit_distance_at_most_one, is_official_domain, registrable_domain
)

_MAX_LINES = 400
_ADDRESS = r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,8}"
_ADDRESS_RE = re.compile(r"(?<![\w.%+\-])" + _ADDRESS)
_ADDRESS_ONLY_RE = re.compile(r"[\s<(\[•·|]*" + _ADDRESS + r"[\s>)\]•·|v˅⌄]*")
_NAME_THEN_ADDRESS_RE = re.compile(r"\s*([^\n<>@•·]{2,80}?)\s*[<(\[•·]\s*(" + _ADDRESS + r")")
# "service@bank.com <somebody@elsewhere.com>": the first address is only a name, the second one is real
_ADDRESS_AS_NAME_RE = re.compile(
    r"(?<![\w.%+\-])[\"'“]?(" + _ADDRESS + r")[\"'”]?\s{0,3}[<(\[]\s{0,3}(" + _ADDRESS + r")"
)

_LABELS = {
    "from": r"from|จาก|von|expéditeur|发件人|差出人",
    "sent_by": r"sent[\s\-]by|mailed[\s\-]by|signed[\s\-]by|ส่งโดย|ลงชื่อโดย|enviado\s+por|envoyé\s+par|gesendet\s+von|发送者|送信元",
    "to": r"to|cc|bcc|ถึง|สำเนาถึง|para|à|an|收件人|宛先",
}
# With a colon the label is certain. Without one ("From  Alex • alex@...") an address must follow in a mail app's style.
_LABEL_RE = re.compile(
    r"(?i)^\s*(?:" + "|".join(f"(?P<{kind}>{words})" for kind, words in _LABELS.items()) + r")(?P<end>\s*[:：]|\s+|$)(?P<rest>.*)$"
)

_GREETING_RE = re.compile(
    r"(?im)^\s*(?:dear|hello|hi|hey|sorry|attention|attn|welcome|good\s+(?:morning|afternoon|evening)|hola|estimad[oa]|bonjour|cher|hallo|"
    r"sehr\s+geehrte[rs]?|เรียน(?:คุณ)?|สวัสดี(?:คุณ)?|尊敬的|亲爱的)\s*[,:]?\s*(?:user\s+|customer\s+)?(" + _ADDRESS + r")"
)
_SENT_TO_RE = re.compile(
    r"(?i)\b(?:sent\s+to|intended\s+for|addressed\s+to|delivered\s+to|subscribed\s+as|signed\s+in\s+as|account|user|username|"
    r"e-?mail(?:\s+address)?)\s*[:：]?\s{0,3}[<(]?(" + _ADDRESS + r")"
)

_TRUST_CLAIM_RE = re.compile(
    r"(?i)\b(?:trusted|verified|safe|approved|official|authentic|genuine|secure|certified)\s+(?:e-?mail\s+)?sender\b"
    r"|ผู้ส่งที่(?:เชื่อถือได้|ปลอดภัย|ได้รับการ(?:ยืนยัน|รับรอง))"
)
_SERVICE_WORD_RE = re.compile(
    r"(?i)alert|notic|notif|support|billing|secur|service|account|verif|update|payment|invoice|storage|cloud|refund|deliver|admin|warning|renew"
)
# A subject line used as the sender's name: 'Payment_Declined', 'Account_Suspended'
_NOTICE_NAME_RE = re.compile(
    r"(?im)^\W{0,4}((?:payment|account|billing|invoice|storage|cloud|security|delivery|package|parcel|subscription|order|card|password|mailbox)"
    r"_(?:\w{2,15}_){0,2}(?:declined|failed|failure|suspended|locked|blocked|limited|overdue|expired|expiring|full|alert|warning|"
    r"notice|pending|unpaid|cancell?ed|problem|update|required))\b"
)
_SPAM_NOTICE_RE = re.compile(
    r"(?i)why\s+is\s+this\s+message\s+in\s+spam|similar\s+to\s+messages\s+that\s+were\s+identified\s+as\s+spam"
    r"|\bthis\s+message\s+(?:seems|might\s+be|looks)\s+(?:dangerous|suspicious)|\bbe\s+careful\s+with\s+this\s+message"
    r"|(?:was|were|been)\s+identified\s+as\s+(?:spam|phishing|junk)"
    r"|(?:เหตุใด|ทำไม)ข้อความนี้(?:จึง)?อยู่ใน(?:จดหมายขยะ|สแปม)|(?:ระบุ|ถือ)ว่าเป็น(?:จดหมายขยะ|สแปม)"
)

# Endings used inside company and home networks or in documentation: real use, but not in the public list
_PRIVATE_ENDINGS = {
    "local", "localhost", "localdomain", "lan", "internal", "intranet", "corp", "home", "private", "onion", "test", "example", "invalid"
}
_COMMON_ENDINGS = ("com", "net", "org", "edu", "gov", "info", "biz")
_JOINED_SUFFIXES = {s.replace(".", "") for s in MULTI_PART_SUFFIXES}


@dataclass(frozen=True)
class MailParty:
    """One name and address from the top of an e-mail."""
    role: str  # 'from', 'sent_by', 'to'
    name: str
    address: str

    @property
    def local(self) -> str:
        return self.address.rpartition("@")[0]

    @property
    def domain(self) -> str:
        return self.address.rpartition("@")[2].lower()


def _ending(domain: str) -> str:
    return domain.rpartition(".")[2].lower()


def _looks_misread(ending: str) -> bool:
    """True when text recognition may have damaged a real ending: '.corn', '.c0m', '.cam', '.coth'."""
    repaired = ending.replace("rn", "m").replace("0", "o").replace("1", "l")
    return repaired in REAL_DOMAIN_ENDINGS or ending in _JOINED_SUFFIXES or any(
        edit_distance_at_most_one(repaired, common) for common in _COMMON_ENDINGS
    )


def has_impossible_ending(domain: str) -> bool:
    """True for an address that cannot receive or send mail, because no such domain ending exists ('pfx.qqz')."""
    ending = _ending(domain)
    return (
        len(ending) >= 2 and ending.isascii() and ending.isalpha()
        and ending not in REAL_DOMAIN_ENDINGS and ending not in _PRIVATE_ENDINGS
        and f".{ending}" not in FILE_EXTENSIONS and not _looks_misread(ending)
    )


def _join_wrapped_addresses(text: str) -> str:
    """Repairs an address that a narrow screen splits over two lines ('name@mail.exam' / 'ple.com>')."""
    def join(m: "re.Match[str]") -> str:
        start, rest = m.group(1), m.group(2)
        if rest.startswith("."):
            return start + rest  # 'name@mail' / '.com': Gmail breaks a long address before the last dot
        if _ending(start) in REAL_DOMAIN_ENDINGS and "." in start:
            return m.group(0)
        whole = start + rest
        if "." not in whole or (_ending(whole) not in REAL_DOMAIN_ENDINGS and "." in start):
            return m.group(0)
        return whole

    return re.sub(r"(?<=\w)(@[A-Za-z0-9.\-]{0,120})\n[ \t]{0,20}(\.?[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,6})(?=[>)\s]|$)", join, text)


def read_mail_parties(text: str) -> List[MailParty]:
    """Finds the senders and recipients that are shown at the top of an e-mail."""
    parties: List[MailParty] = []
    lines = text.split("\n")[:_MAX_LINES]
    waiting: Optional[str] = None  # a label whose address is on one of the next two lines
    waiting_name, waited = "", 0

    for line in lines:
        label = _LABEL_RE.match(line)
        role = next((k for k in _LABELS if label.group(k)), None) if label else None
        rest = label.group("rest") if label else line
        certain = bool(label and label.group("end").strip())
        found = _ADDRESS_RE.search(rest)
        name = rest[:found.start()].strip(" \t<([•·|\"'“”") if found else rest.strip()

        if role and not certain:
            # 'To cancel, write to x@y.com' is a sentence, 'To x@y.com' and 'From Alex • x@y.com' are labels
            bracketed = bool(found and re.search(r"[<(\[•·|]\s*$", rest[:found.start()]))
            if found and name and not bracketed or (not found and rest.strip()):
                role, rest = None, line
                found = _ADDRESS_RE.search(line)

        if role:
            waiting = None
            if found:
                parties.append(MailParty(role, name[:80], found.group(0)))
            else:
                waiting, waiting_name, waited = role, name[:80], 0
            continue
        if not found:
            waited += 1
            if waiting and not waiting_name:
                waiting_name = line.strip()[:80]
            if waited > 2:
                waiting = None
            continue

        named = _NAME_THEN_ADDRESS_RE.match(line)
        if waiting and (named or _ADDRESS_ONLY_RE.fullmatch(line)):
            parties.append(MailParty(waiting, (named.group(1).strip() if named else waiting_name), found.group(0)))
        elif named:
            parties.append(MailParty("from", named.group(1).strip(" \"'“”"), named.group(2)))
        elif _ADDRESS_ONLY_RE.fullmatch(line) and has_impossible_ending(found.group(0).rpartition("@")[2]):
            parties.append(MailParty("from", "", found.group(0)))  # the address alone on a line, as on a phone
        waiting = None
    return parties


def recipient_addresses(text: str) -> Set[str]:
    """Addresses of the reader: on the To line, in the greeting, or after 'this e-mail was sent to'."""
    found = {p.address for p in read_mail_parties(text) if p.role == "to"}
    found.update(_GREETING_RE.findall(text))
    found.update(_SENT_TO_RE.findall(text))
    return {a.lower().rstrip(".") for a in found}


_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u2060\ufeff\u00ad"))
_WORD_RE = re.compile(r"[^\s]{1,80}")


def _is_styled(ch: str) -> bool:
    return "\U0001d400" <= ch <= "\U0001d7ff"  # bold, italic and script copies of ordinary letters


def _imitates_latin(ch: str) -> bool:
    return ord(ch) > 0x36F and ch.lower() in CONFUSABLE_CHARS


def plain_letters(text: str) -> str:
    """
    Undoes letters that are disguised to slip past filters: styled copies of letters, invisible characters, and
    Cyrillic or Greek letters inside a Latin word. Web addresses keep their letters, which are checked separately.
    """
    if text.isascii():
        return text
    text = "".join(unicodedata.normalize("NFKC", c) if _is_styled(c) else c for c in text.translate(_INVISIBLE))

    def repair(m: "re.Match[str]") -> str:
        word = m.group(0)
        if "." in word.strip(".,!?") or "/" in word or not re.search(r"[a-zA-Z]", word):
            return word
        return "".join(
            (CONFUSABLE_CHARS[c.lower()].upper() if c.isupper() else CONFUSABLE_CHARS[c.lower()]) if _imitates_latin(c) else c
            for c in word
        )

    return _WORD_RE.sub(repair, text)


def find_disguised_word(text: str) -> Optional[str]:
    """A word that mixes ordinary letters with look-alikes. A word that is bold as a whole is only decoration."""
    if text.isascii():
        return None
    for word in re.findall(r"[^\W\d_]{4,40}", text):
        if sum(c.isascii() for c in word) >= 2 and any(_is_styled(c) or _imitates_latin(c) for c in word):
            return word
    return None


def _letters(value: str) -> str:
    return "".join(c for c in value.lower() if c.isalpha())


def check_sender(text: str) -> List[Dict[str, Any]]:
    """
    Returns one finding per suspicious trait of the sender, in the form used by analyze_text_semantics:
    key, code, weight, English and Thai title, explanation, the text that shows it, and whether it is strong evidence.
    """
    findings: List[Dict[str, Any]] = []

    def add(code: str, weight: int, title: str, title_th: str, explanation: str, evidence: str, strong: bool) -> None:
        findings.append({
            "key": "sender", "code": code, "weight": weight, "title": title, "title_th": title_th,
            "explanation": explanation, "evidence": evidence, "is_strong": strong
        })

    if "@" in text:
        text = _join_wrapped_addresses(text)
        parties = read_mail_parties(text)
        senders = [p for p in parties if p.role != "to"]
        from_lines = [p for p in senders if p.role == "from"]

        fake = next((p for p in senders if has_impossible_ending(p.domain)), None)
        if fake:
            add(
                "IND_IMPOSSIBLE_SENDER_ADDRESS", 30,
                "Sender Address That Cannot Exist", "ที่อยู่ผู้ส่งไม่มีอยู่จริง (Impossible Sender Address)",
                f"The sender's address ends in '.{_ending(fake.domain)}', and no such internet address ending exists. "
                "A real company writes from its own website address.",
                fake.local, True
            )

        disguised = next((
            m for m in _ADDRESS_AS_NAME_RE.finditer(text)
            if registrable_domain(m.group(1).rpartition("@")[2]) != registrable_domain(m.group(2).rpartition("@")[2])
        ), None)
        if disguised:
            copies_known_company = is_official_domain(disguised.group(1).rpartition("@")[2])
            add(
                "IND_ADDRESS_AS_SENDER_NAME", 45 if copies_known_company else 25,
                "Another Address Shown as the Sender's Name", "ใช้ที่อยู่อีเมลอื่นเป็นชื่อผู้ส่ง (Disguised Sender)",
                f"The name of the sender is written like the address '{disguised.group(1)}', but the message comes from "
                f"'{disguised.group(2)}'. Mail apps show the name first, so the real address is easy to miss.",
                disguised.group(2).rpartition("@")[0], True
            )

        numbered = next((
            p for p in senders
            if sum(c.isdigit() for c in p.local) >= 5 and _SERVICE_WORD_RE.search(p.local) and not is_official_domain(p.domain)
        ), None)
        if numbered:
            add(
                "IND_RANDOM_SENDER_NUMBERS", 10,
                "Random Numbers in the Sender Address", "ที่อยู่ผู้ส่งมีตัวเลขสุ่ม (Random Sender Numbers)",
                "The sender's address is a word such as 'alert' followed by a long number. Spammers create thousands of such addresses.",
                numbered.local, False
            )

        # The reader's own name as the name of the sender
        readers = {_letters(p.local) for p in parties if p.role in ("to", "sent_by")} - {""}
        own_name = next((
            p for p in from_lines
            if len(_letters(p.name)) >= 5 and _letters(p.name) in readers and _letters(p.name) not in _letters(p.local)
        ), None)
        if own_name:
            add(
                "IND_OWN_NAME_AS_SENDER", 15,
                "Your Own Name Used as the Sender", "ใช้ชื่อของคุณเป็นชื่อผู้ส่ง (Your Name as Sender)",
                "The message shows the same name for the sender and the reader, but it was sent from an unrelated address. "
                "Your own name looks familiar, so you may trust the message.",
                own_name.local, True
            )

        sent_by = next((p for p in senders if p.role == "sent_by"), None)
        if sent_by and from_lines and registrable_domain(sent_by.domain) != registrable_domain(from_lines[0].domain):
            add(
                "IND_SENDER_MISMATCH", 10,
                "'From' and 'Sent by' Do Not Match", "ที่อยู่ผู้ส่งไม่ตรงกัน (Sender Mismatch)",
                "The address in 'From' and the address in 'Sent by' belong to different websites. "
                "This can happen with newsletters, but a genuine notice about your account normally uses one.",
                sent_by.local, False
            )

        greeting = _GREETING_RE.search(text)
        if greeting:
            add(
                "IND_GREETING_BY_ADDRESS", 10,
                "Greets You by E-mail Address", "เรียกคุณด้วยที่อยู่อีเมล (Greeting by E-mail Address)",
                "The message greets you with your e-mail address instead of your name. "
                "Spammers often know nothing else about you; a company you pay usually knows your name.",
                greeting.group(1).rpartition("@")[0], False
            )

    trust = _TRUST_CLAIM_RE.search(text)
    if trust and _claims_trust_as_sender(text, trust):
        add(
            "IND_SELF_DECLARED_TRUST", 25,
            "Calls Itself a 'Trusted Sender'", "อ้างตัวว่าเป็นผู้ส่งที่เชื่อถือได้ (Self-Declared Trust)",
            f"The sender chose the name '{trust.group(0)}'. Anyone can type any name there; it was not checked by your mail app.",
            trust.group(0), True
        )

    notice_name = _NOTICE_NAME_RE.search(text)
    if notice_name:
        add(
            "IND_NOTICE_AS_SENDER_NAME", 15,
            "A Warning Used as the Sender's Name", "ใช้คำเตือนเป็นชื่อผู้ส่ง (Warning as Sender Name)",
            f"The message is labelled '{notice_name.group(1)}'. Real companies write under their own name, not under a warning.",
            notice_name.group(1), True
        )

    banner = _SPAM_NOTICE_RE.search(text)
    if banner:
        add(
            "IND_MAIL_APP_WARNING", 20,
            "Your Mail App Already Marked This Message", "แอปอีเมลเตือนว่าเป็นสแปม (Marked by Your Mail App)",
            "The screenshot shows a warning from the mail app itself. Advertising can end up in spam too, "
            "but do not move the message to your inbox or open its links.",
            banner.group(0).split("\n")[0], False
        )
    return findings


def _claims_trust_as_sender(text: str, claim: "re.Match[str]") -> bool:
    """'Trusted Sender <a@b.com>' or 'Sent by: Trusted Sender', not a sentence about trusted senders."""
    line_start = text.rfind("\n", 0, claim.start()) + 1
    line_end = text.find("\n", claim.end())
    before = text[line_start:claim.start()].strip()
    after = text[claim.end():line_end if line_end >= 0 else len(text)][:160].strip()
    label = _LABEL_RE.match(before + " ") if before else None
    return bool(
        (not before or label) and (not after or re.match(r"[<(\[•·|]?\s*" + _ADDRESS, after)) and (label or after)
    )
