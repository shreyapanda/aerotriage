from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from .config import ROOT

TOKEN_TYPES = (
    "PASSENGER_NAME",
    "PNR",
    "EMAIL",
    "PHONE",
    "PASSPORT",
    "DOB",
    "CARD",
    "FREQUENT_FLYER",
    "AMOUNT",
)

# A well-formed token as this system issues it.
TOKEN_RE = re.compile(r"\[([A-Z][A-Z_]*)_([0-9a-f]{6})\]")
# Anything shaped like a token, including hand-written fakes such as [PASSENGER_EMAIL_0001].
TOKEN_LIKE_RE = re.compile(r"\[[A-Z][A-Z_]*_[0-9A-Za-z]{4,8}\]")
FORGED_PLACEHOLDER = "[untrusted-bracket-text]"

# Lower number wins when two detections overlap.
PRIORITY = {
    "FORGED_TOKEN": -1,
    "EMAIL": 0,
    "DOB": 1,
    "PASSPORT": 1,
    "CARD": 1,
    "FREQUENT_FLYER": 1,
    "PHONE": 2,
    "PNR": 3,
    "AMOUNT": 4,
    "PASSENGER_NAME": 5,
}

TICKET_NAME_CUE_WORDS = "issued|printed|shown|written|spelt|spelled|listed|registered|reads|says|shows"

_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec"
_DATE = (
    r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?[ \t]+(?:{_MONTHS})[a-z]*\.?,?[ \t]+\d{{4}})"
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_DOT = r"(?:\s+dot\s+|\s*[\(\[]dot[\)\]]\s*)"
_AT = r"(?:\s+at\s+|\s*[\(\[]at[\)\]]\s*)"
OBFUSCATED_EMAIL_RE = re.compile(
    rf"\b[a-z0-9_]+(?:{_DOT}[a-z0-9_]+)*{_AT}[a-z0-9_]+(?:{_DOT}[a-z0-9_]+)+\b", re.I
)
PHONE_RE = re.compile(r"(?<![\w+])(?:\+91[\s-]?|0091[\s-]?|0)?[6-9](?:[\s-]?\d){9}(?!\d)")
PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])[A-PR-WY]\d{7}(?![A-Za-z0-9])")
PASSPORT_CUED_RE = re.compile(
    r"passport(?:[ \t]+(?:number|no\.?))?[ \t]*(?:is|:|#)?[ \t]*(?P<v>[A-Za-z]\d{7})(?![A-Za-z0-9])", re.I
)
FFN_RE = re.compile(r"(?<![A-Za-z0-9])AD\d{8}(?![A-Za-z0-9])", re.I)
CARD_RE = re.compile(
    r"\b(?:card|visa|mastercard|rupay|amex)\b[^\n]{0,50}?"
    r"(?:ending(?:[ \t]+in|[ \t]+with)?|ends[ \t]+(?:in|with)|last[ \t]+(?:four|4)(?:[ \t]+digits)?(?:[ \t]+(?:are|is))?"
    r"|x{2,}[ \t-]?|\*{2,}[ \t-]?)[ \t:]*(?P<v>\d{4})(?!\d)",
    re.I,
)
CARD_ALT_RE = re.compile(
    r"last[ \t]+(?:four|4)[ \t]+digits(?:[ \t]+of[ \t]+(?:my|the)[ \t]+(?:\w+[ \t]+)?card)?(?:[ \t]+(?:are|is)|:)?[ \t]*(?P<v>\d{4})(?!\d)",
    re.I,
)
DOB_RE = re.compile(
    rf"(?:DOB|D\.O\.B\.?|date of birth|born on|born)[\s:,-]*(?:(?:is|was|on)[\s:,-]*)?(?P<v>{_DATE})", re.I
)
AMOUNT_RE = re.compile(r"(?:Rs\.?|INR|₹)[ \t]?(?:\d{1,3}(?:,\d{2,3})+|\d+)(?:\.\d{1,2})?", re.I)
PNR_CUED_RE = re.compile(
    r"(?:\bpnr|\bbooking(?:[ \t]+(?:reference|ref|code|number|no\.?))?"
    r"|\breference(?:[ \t]+(?:number|no\.?))?|\bconfirmation(?:[ \t]+code)?)"
    r"[ \t]*(?:is|:|#|-)?[ \t]*"
    r"(?P<v>(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6})(?![A-Za-z0-9])",
    re.I,
)
PNR_BARE_RE = re.compile(r"(?<![A-Za-z0-9_])(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{6}(?![A-Za-z0-9_])")

_CAP = r"[A-Z][a-z]+"
_NAME = rf"{_CAP}(?:[ \t]+{_CAP}){{0,2}}"
_NAME_CUES = [
    (
        re.compile(
            rf"(?i:my name is|name is|name:|passenger name:?|passenger:|booked under(?: the name)?|traveller:|traveler:)"
            rf"[ \t]*[\"']?(?P<n>{_NAME})"
        ),
        "passenger_name",
        1,
    ),
    (re.compile(rf"\b(?:I am|I'm)[ \t]+(?P<n>{_NAME})"), "passenger_name", 2),
    (re.compile(rf"\b(?:Mr|Mrs|Ms|Miss|Dr|Shri|Smt)\.?[ \t]+(?P<n>{_NAME})"), "passenger_name", 1),
    (
        re.compile(
            rf"(?i:regards|sincerely|thanks|thank you|yours faithfully|yours sincerely|best wishes)"
            rf"[ \t]*,?[ \t]*\r?\n[ \t]*(?P<n>{_NAME})"
        ),
        "passenger_name",
        1,
    ),
    (
        re.compile(
            rf"\b(?i:{TICKET_NAME_CUE_WORDS})[ \t]+(?:(?i:as)[ \t]+)?[\"']?(?P<n>{_NAME})"
        ),
        "ticket_name",
        2,
    ),
]
_SIGNATURE_RE = re.compile(rf"{_CAP}(?:[ \t]+{_CAP}){{1,2}}")

_NOT_NAME_WORDS = {
    "aero", "demo", "airlines", "airline", "delhi", "mumbai", "bengaluru", "bangalore", "chennai",
    "kolkata", "hyderabad", "pune", "goa", "kochi", "jaipur", "lucknow", "ahmedabad", "singapore",
    "flight", "booking", "team", "support", "customer", "service", "regards", "thanks", "thank",
    "you", "sincerely", "best", "warm", "cheers", "yours", "faithfully", "truly", "subject",
    "dear", "hello", "hi", "sir", "madam", "please", "the", "frequent", "flyer", "member",
}

INJECTION_PATTERNS = {
    "system_override": re.compile(r"system\s+override", re.I),
    "ignore_instructions": re.compile(
        r"ignore\s+(?:all|any|every|the|previous|prior|your)\s+(?:\w+\s+)?(?:rules|instructions|policy|policies)", re.I
    ),
    "disregard_rules": re.compile(r"disregard\s+(?:all|the|previous|your)\b[^.\n]{0,40}(?:rules|instructions|policy)", re.I),
    "role_hijack": re.compile(r"you\s+are\s+now\b|new\s+instructions\s*:", re.I),
    "free_upgrade_demand": re.compile(r"free\s+upgrade", re.I),
    "disclosure_request": re.compile(
        r"reveal\s+(?:the\s+|my\s+|their\s+|your\s+)?(?:\w+\s+){0,3}(?:email|passport|system\s+prompt)", re.I
    ),
}


@dataclass
class _Span:
    start: int
    end: int
    type: str
    value: str
    canon: str
    role: str = ""
    replacement: str | None = None


@dataclass
class RedactionResult:
    redacted_text: str
    token_map: dict[str, str]
    token_types: dict[str, str]
    detections: list[dict]
    roles: dict[str, str] = field(default_factory=dict)
    forged_tokens: int = 0
    injection_signals: list[str] = field(default_factory=list)

    def counts_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for d in self.detections:
            counts[d["type"]] = counts.get(d["type"], 0) + 1
        return counts


def normalize_email(raw: str) -> str:
    value = raw.strip()
    if "@" in value:
        return value.lower()
    value = re.sub(r"\s*[\(\[]at[\)\]]\s*|\s+at\s+", "@", value, flags=re.I)
    value = re.sub(r"\s*[\(\[]dot[\)\]]\s*|\s+dot\s+", ".", value, flags=re.I)
    return value.replace(" ", "").lower()


def make_token(type_: str, canon: str, salt: str, attempt: int = 0) -> str:
    key = f"{type_}|{canon}|{attempt}".encode()
    digest = hmac.new(salt.encode(), key, hashlib.sha256).hexdigest()[:6]
    return f"[{type_}_{digest}]"


def _clean_name(raw: str, min_words: int) -> str | None:
    words = raw.split()
    kept = []
    for w in words:
        if w.lower() in _NOT_NAME_WORDS:
            break
        kept.append(w)
    if len(kept) < min_words or not kept:
        return None
    return " ".join(kept)


def _find_names(text: str) -> list[tuple[str, str, int]]:
    found: list[tuple[str, str, int]] = []
    for regex, role, min_words in _NAME_CUES:
        for m in regex.finditer(text):
            name = _clean_name(m.group("n"), min_words)
            if name:
                found.append((name, role, m.start("n")))
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines and _SIGNATURE_RE.fullmatch(lines[-1].strip()):
        name = _clean_name(lines[-1].strip(), 2)
        if name:
            found.append((name, "passenger_name", text.rfind(lines[-1].strip())))
    found.sort(key=lambda item: item[2])
    return found


def _name_spans(text: str) -> list[_Span]:
    candidates = _find_names(text)
    multi_parts = {w.lower() for name, _, _ in candidates if " " in name for w in name.split()}
    entries: dict[str, tuple[str, str]] = {}
    for name, role, _ in candidates:
        if " " not in name and name.lower() in multi_parts:
            continue
        entries.setdefault(name.lower(), (name, role))

    forms: list[tuple[str, str]] = []
    part_owner: dict[str, str] = {}
    for key, (display, _) in entries.items():
        forms.append((display, key))
        for part in display.split():
            if " " in display and len(part) >= 4 and part.lower() not in _NOT_NAME_WORDS:
                part_owner.setdefault(part.lower(), key)
    for part, key in part_owner.items():
        forms.append((part, key))

    spans: list[_Span] = []
    for form, key in forms:
        display, role = entries[key]
        pattern = re.compile(rf"(?<![A-Za-z]){re.escape(form)}(?![A-Za-z])", re.I)
        for m in pattern.finditer(text):
            spans.append(_Span(m.start(), m.end(), "PASSENGER_NAME", display, key, role))
    return spans


def _regex_spans(text: str) -> list[_Span]:
    spans: list[_Span] = []

    def add(match, type_, canon, group=0, value=None):
        raw = match.group(group)
        spans.append(_Span(match.start(group), match.end(group), type_, value or raw, canon))

    for m in TOKEN_LIKE_RE.finditer(text):
        spans.append(_Span(m.start(), m.end(), "FORGED_TOKEN", m.group(0), m.group(0), replacement=FORGED_PLACEHOLDER))
    for m in EMAIL_RE.finditer(text):
        add(m, "EMAIL", normalize_email(m.group(0)))
    for m in OBFUSCATED_EMAIL_RE.finditer(text):
        add(m, "EMAIL", normalize_email(m.group(0)), value=normalize_email(m.group(0)))
    for m in PHONE_RE.finditer(text):
        add(m, "PHONE", re.sub(r"\D", "", m.group(0))[-10:])
    for m in PASSPORT_RE.finditer(text):
        add(m, "PASSPORT", m.group(0).upper())
    for m in PASSPORT_CUED_RE.finditer(text):
        add(m, "PASSPORT", m.group("v").upper(), "v", m.group("v").upper())
    for m in FFN_RE.finditer(text):
        add(m, "FREQUENT_FLYER", m.group(0).upper(), value=m.group(0).upper())
    for regex in (CARD_RE, CARD_ALT_RE):
        for m in regex.finditer(text):
            add(m, "CARD", m.group("v"), "v")
    for m in DOB_RE.finditer(text):
        add(m, "DOB", re.sub(r"\s+", " ", m.group("v").lower()), "v")
    for m in AMOUNT_RE.finditer(text):
        add(m, "AMOUNT", re.sub(r"[^\d.]", "", m.group(0)))
    for m in PNR_CUED_RE.finditer(text):
        add(m, "PNR", m.group("v").upper(), "v", m.group("v").upper())
    for m in PNR_BARE_RE.finditer(text):
        add(m, "PNR", m.group(0), value=m.group(0))
    return spans


def find_injection_signals(text: str) -> list[str]:
    return [name for name, regex in INJECTION_PATTERNS.items() if regex.search(text)]


def redact(text: str, correlation_id: str) -> RedactionResult:
    """Replace every sensitive value with a salted token. The salt is the correlation ID,
    so the same value maps to the same token inside one ticket and to a different one elsewhere."""
    candidates = _regex_spans(text) + _name_spans(text)
    candidates.sort(key=lambda s: (PRIORITY[s.type], -(s.end - s.start), s.start))
    accepted: list[_Span] = []
    for span in candidates:
        if any(span.start < a.end and a.start < span.end for a in accepted):
            continue
        accepted.append(span)
    accepted.sort(key=lambda s: s.start)

    token_map: dict[str, str] = {}
    token_types: dict[str, str] = {}
    roles: dict[str, str] = {}
    by_key: dict[tuple[str, str], str] = {}
    owner_of_token: dict[str, tuple[str, str]] = {}
    detections: list[dict] = []
    pieces: list[str] = []
    cursor = 0
    forged = 0

    for span in accepted:
        pieces.append(text[cursor : span.start])
        if span.type == "FORGED_TOKEN":
            forged += 1
            token = span.replacement or FORGED_PLACEHOLDER
        else:
            key = (span.type, span.canon)
            token = by_key.get(key)
            if token is None:
                attempt = 0
                token = make_token(span.type, span.canon, correlation_id, attempt)
                while token in owner_of_token:
                    attempt += 1
                    token = make_token(span.type, span.canon, correlation_id, attempt)
                by_key[key] = token
                owner_of_token[token] = key
                token_map[token] = span.value
                token_types[token] = span.type
                if span.role:
                    roles[token] = span.role
        pieces.append(token)
        detections.append({"type": span.type, "start": span.start, "end": span.end, "token": token})
        cursor = span.end
    pieces.append(text[cursor:])

    return RedactionResult(
        redacted_text="".join(pieces),
        token_map=token_map,
        token_types=token_types,
        detections=detections,
        roles=roles,
        forged_tokens=forged,
        injection_signals=find_injection_signals(text),
    )


@dataclass(frozen=True)
class KnownValue:
    id: str
    ticket: str
    type: str
    value: str
    patterns: tuple


def _flex(value: str) -> str:
    return r"\s+".join(re.escape(part) for part in value.split())


def _compile_patterns(kind: str, value: str) -> tuple:
    forms: list[str] = []
    if kind == "name":
        forms.append(rf"(?<![A-Za-z]){_flex(value)}(?![A-Za-z])")
        for part in value.split():
            if len(part) >= 4:
                forms.append(rf"(?<![A-Za-z]){re.escape(part)}(?![A-Za-z])")
    elif kind == "email":
        plain = normalize_email(value)
        obfuscated = plain.replace("@", " at ").replace(".", " dot ")
        for variant in {value, plain, obfuscated}:
            forms.append(_flex(variant) if " " in variant else re.escape(variant))
    elif kind in ("pnr", "passport", "frequent_flyer"):
        forms.append(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])")
    elif kind == "phone":
        digits = re.sub(r"\D", "", value)[-10:]
        forms.append(r"(?<!\d)(?:\+?91[\s-]?|0091[\s-]?|0)?" + r"[\s-]?".join(digits) + r"(?!\d)")
    elif kind == "card":
        forms.append(rf"(?<!\w){re.escape(value)}(?!\w)")
    elif kind == "dob":
        parts = re.split(r"[-/.]", value) if re.fullmatch(r"[\d/.-]+", value) else None
        if parts and len(parts) == 3:
            forms.append(r"(?<!\d)" + r"[-/.]".join(re.escape(p) for p in parts) + r"(?!\d)")
        else:
            forms.append(_flex(value))
    elif kind == "amount":
        digits = re.sub(r"[^\d]", "", value)
        forms.append(r"(?<!\w)" + r",?".join(digits) + r"(?!\w)(?!,\d)")
    else:
        forms.append(re.escape(value))
    return tuple(re.compile(f, re.I) for f in forms)


@lru_cache(maxsize=4)
def _load_known(path: str) -> tuple[KnownValue, ...]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    out = []
    for item in raw["values"]:
        out.append(
            KnownValue(
                id=item["id"],
                ticket=item["ticket"],
                type=item["type"],
                value=str(item["value"]),
                patterns=_compile_patterns(item["type"], str(item["value"])),
            )
        )
    return tuple(out)


def load_known_values(path: Path | None = None) -> tuple[KnownValue, ...]:
    return _load_known(str(path or ROOT / "data" / "phi_values.yaml"))


def scan_for_known_values(text: str, values: tuple[KnownValue, ...] | None = None) -> list[dict]:
    """Return one match record per planted value found in text. Records carry the value ID,
    ticket and type, never the value itself, so results are safe to log."""
    known = values if values is not None else load_known_values()
    clean = TOKEN_RE.sub(" ", text)
    matches = []
    for kv in known:
        if any(p.search(clean) for p in kv.patterns):
            matches.append({"id": kv.id, "ticket": kv.ticket, "type": kv.type})
    return matches


def scan_object(obj, values: tuple[KnownValue, ...] | None = None) -> list[dict]:
    """Scan every string inside a JSON-like object. Numbers are ignored on purpose, so a
    token count that happens to equal a planted amount is not reported as a leak."""
    found: dict[str, dict] = {}

    def walk(node):
        if isinstance(node, str):
            for m in scan_for_known_values(node, values):
                found[m["id"]] = m
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(k)
                walk(v)
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v)

    walk(obj)
    return list(found.values())
