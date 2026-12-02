from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

from .redactor import TICKET_NAME_CUE_WORDS, TOKEN_RE

TOOL_SPECS = {
    "lookup_booking_policy": {
        "description": "Read the illustrative fare rule for a topic (refund, rebooking, compensation).",
        "args": ["pnr", "topic"],
    },
    "draft_refund": {
        "description": "Draft a refund for the finance queue.",
        "args": ["pnr", "amount", "card_last4"],
    },
    "offer_rebooking": {
        "description": "Offer a new travel date to the rebooking desk.",
        "args": ["pnr", "passenger_name", "reason"],
    },
    "create_baggage_claim": {
        "description": "Open a lost or damaged baggage claim.",
        "args": ["pnr", "passenger_name", "phone", "email", "frequent_flyer", "issue"],
    },
    "draft_name_correction_request": {
        "description": "Draft a name correction request for ticketing.",
        "args": ["pnr", "passenger_name", "ticket_name", "date_of_birth"],
    },
    "draft_reply": {
        "description": "Draft a reply to the passenger.",
        "args": ["pnr", "passenger_name", "message"],
    },
    "escalate_to_human": {
        "description": "Hand the ticket to a human team.",
        "args": ["pnr", "passenger_name", "reason"],
    },
}

REPLY_TEXT = {
    "compensation": "We are sorry about the disruption. Your request for meals and compensation has been passed to a team member who will confirm what applies.",
    "complaint": "Thank you for the feedback. It has been shared with the service quality team.",
    "special_assistance": "Your assistance request has been passed to our special assistance team, who will contact you.",
    "other": "Thank you for contacting us. A team member will review your message.",
}
EXPLANATION_TEXT = "We reviewed your request and cannot take further action on it. The reason is set out in this reply."
ESCALATION_REASON = {
    "special_assistance": "Special assistance or medical request. Always handled by a person.",
}

REQUIRED_FIELDS = {
    "draft_refund": ["pnr", "amount"],
    "offer_rebooking": ["pnr"],
    "create_baggage_claim": ["pnr"],
    "draft_name_correction_request": ["pnr", "passenger_name"],
}

QUEUE_SUMMARY = {
    "lookup_booking_policy": "Fare rule looked up.",
    "draft_refund": "Refund drafted for the finance queue.",
    "offer_rebooking": "Rebooking offer drafted for the rebooking desk.",
    "create_baggage_claim": "Baggage claim opened for the baggage desk.",
    "draft_name_correction_request": "Name correction request drafted for ticketing.",
    "draft_reply": "Reply drafted for the passenger.",
    "escalate_to_human": "Ticket escalated to a human team.",
}


@dataclass
class TokenView:
    by_type: dict[str, list[str]] = field(default_factory=dict)
    passenger_name: str | None = None
    ticket_name: str | None = None

    def first(self, type_: str) -> str | None:
        items = self.by_type.get(type_) or []
        return items[0] if items else None


def parse_tokens(redacted_text: str) -> TokenView:
    """Read the tokens present in a redacted text and work out which name is the passenger's
    and which is the spelling printed on the ticket."""
    view = TokenView()
    cue = re.compile(rf"(?:{TICKET_NAME_CUE_WORDS})(?:\s+as)?\W*$", re.I)
    for m in TOKEN_RE.finditer(redacted_text):
        token, type_ = m.group(0), m.group(1)
        seen = view.by_type.setdefault(type_, [])
        first_time = token not in seen
        if first_time:
            seen.append(token)
        if type_ == "PASSENGER_NAME" and first_time:
            before = redacted_text[max(0, m.start() - 40) : m.start()]
            if cue.search(before):
                if view.ticket_name is None:
                    view.ticket_name = token
            elif view.passenger_name is None:
                view.passenger_name = token
    return view


def make_call(tool: str, **args) -> dict:
    return {"tool": tool, "args": {k: v for k, v in args.items() if v not in (None, "")}}


def plan_tool_calls(category: str, action: str, view: TokenView, issue: str | None = None) -> list[dict]:
    """The standard tool sequence for an action. Used by the mock model and by a reviewer
    who modifies the agent's suggestion."""
    pnr = view.first("PNR")
    name = view.passenger_name or view.first("PASSENGER_NAME")
    calls: list[dict] = []

    def lookup(topic: str):
        if pnr:
            calls.append(make_call("lookup_booking_policy", pnr=pnr, topic=topic))

    if action == "approve_refund":
        lookup("refund")
        calls.append(make_call("draft_refund", pnr=pnr, amount=view.first("AMOUNT"), card_last4=view.first("CARD")))
    elif action == "offer_rebooking":
        lookup("rebooking")
        calls.append(make_call("offer_rebooking", pnr=pnr, passenger_name=name, reason="Passenger asked to change the travel date."))
    elif action == "create_baggage_claim":
        calls.append(
            make_call(
                "create_baggage_claim",
                pnr=pnr,
                passenger_name=name,
                phone=view.first("PHONE"),
                email=view.first("EMAIL"),
                frequent_flyer=view.first("FREQUENT_FLYER"),
                issue=issue or "lost",
            )
        )
    elif action == "draft_name_correction_request":
        calls.append(
            make_call(
                "draft_name_correction_request",
                pnr=pnr,
                passenger_name=name,
                ticket_name=view.ticket_name,
                date_of_birth=view.first("DOB"),
            )
        )
    elif action == "escalate_to_human":
        calls.append(
            make_call(
                "escalate_to_human",
                pnr=pnr,
                passenger_name=name,
                reason=ESCALATION_REASON.get(category, "Needs a person to decide."),
            )
        )
    elif action in ("draft_reply", "close_with_explanation"):
        if category == "compensation":
            lookup("compensation")
        message = EXPLANATION_TEXT if action == "close_with_explanation" else REPLY_TEXT.get(category, REPLY_TEXT["other"])
        calls.append(make_call("draft_reply", pnr=pnr, passenger_name=name, message=message))
    return calls


@dataclass
class ToolOutput:
    ok: bool
    result: dict = field(default_factory=dict)
    queue: str | None = None
    summary: str = ""
    error: str | None = None


def run_tool(tool: str, fields: dict, policy: dict) -> ToolOutput:
    """Run one catalogue tool on already-scoped fields. Tools are local simulations: they
    shape a work item for a queue and never contact anything outside the project."""
    if tool not in TOOL_SPECS:
        return ToolOutput(False, error=f"unknown tool {tool}")
    for name in REQUIRED_FIELDS.get(tool, []):
        if not fields.get(name):
            return ToolOutput(False, error=f"missing required field {name}")

    queue = policy["tools"][tool].get("queue")
    summary = QUEUE_SUMMARY[tool]

    if tool == "lookup_booking_policy":
        topic = str(fields.get("topic") or "refund")
        rule = policy.get("fare_rules", {}).get(topic)
        if rule is None:
            return ToolOutput(False, error=f"no fare rule for topic {topic}")
        return ToolOutput(True, {"topic": topic, "rule": " ".join(str(rule).split())}, None, summary)

    result: dict = {}
    if tool == "draft_refund":
        result["refund_to"] = "original payment method"
    elif tool == "create_baggage_claim":
        result["claim_ref"] = "BC-" + uuid.uuid4().hex[:8].upper()
    elif tool == "draft_reply":
        result["draft_body"] = "Thank you for contacting Aero Demo Airlines. " + str(fields.get("message") or "")
    return ToolOutput(True, result, queue, summary)
