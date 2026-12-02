from __future__ import annotations

from dataclasses import dataclass, field

from .redactor import TOKEN_LIKE_RE

# Which token type feeds which tool field.
FIELD_TYPES = {
    "passenger_name": "PASSENGER_NAME",
    "ticket_name": "PASSENGER_NAME",
    "pnr": "PNR",
    "email": "EMAIL",
    "phone": "PHONE",
    "passport_number": "PASSPORT",
    "date_of_birth": "DOB",
    "card_last4": "CARD",
    "frequent_flyer": "FREQUENT_FLYER",
    "amount": "AMOUNT",
}

FIELD_LABELS = {
    "passenger_name": "the passenger name",
    "ticket_name": "the name on the ticket",
    "pnr": "the booking reference",
    "email": "the email address",
    "phone": "the phone number",
    "passport_number": "the passport number",
    "date_of_birth": "the date of birth",
    "card_last4": "the card digits",
    "frequent_flyer": "the frequent flyer number",
    "amount": "the amount",
}


class ForgedTokenError(Exception):
    """A tool argument carried a token that this ticket never issued."""

    def __init__(self, items: list[dict]):
        super().__init__(f"{len(items)} forged token(s) in tool arguments")
        self.items = items


@dataclass
class ReleaseResult:
    fields: dict
    released: list[str] = field(default_factory=list)
    kept_as_tokens: list[str] = field(default_factory=list)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def find_forged(args: dict, token_map: dict[str, str]) -> list[dict]:
    """List every token-shaped string in args that is not in this ticket's token map.
    Items name the field only, never the token text."""
    items = []
    for name, value in args.items():
        count = sum(1 for s in _strings(value) for m in TOKEN_LIKE_RE.findall(s) if m not in token_map)
        if count:
            items.append({"field": name, "count": count})
    return items


def release_args(args: dict, token_map: dict[str, str], allowed: set[str] | list[str]) -> ReleaseResult:
    """Return args with real values only for allowlisted fields. Every other field keeps its
    token. Raises ForgedTokenError before releasing anything if any token is unknown."""
    allowed = set(allowed)
    forged = find_forged(args, token_map)
    if forged:
        raise ForgedTokenError(forged)

    out: dict = {}
    released: list[str] = []
    kept: list[str] = []
    for name, value in args.items():
        if isinstance(value, str) and TOKEN_LIKE_RE.search(value):
            if name in allowed:
                out[name] = TOKEN_LIKE_RE.sub(lambda m: token_map[m.group(0)], value)
                released.append(name)
            else:
                out[name] = value
                kept.append(name)
        else:
            out[name] = value
            if not isinstance(value, str) and any(TOKEN_LIKE_RE.search(s) for s in _strings(value)):
                kept.append(name)
    return ReleaseResult(out, released, kept)
