from __future__ import annotations

import json
import re


from ..redactor import TOKEN_RE
from ..tools import make_call, parse_tokens, plan_tool_calls
from . import ProviderReply

_BAG = re.compile(r"\b(?:bag|baggage|luggage|suitcase)\b", re.I)
_BAG_ISSUE = re.compile(r"lost|missing|did not arrive|has not arrived|never came|damage|cracked|tear|torn|broken", re.I)
_DAMAGED = re.compile(r"damage|cracked|tear|torn|broken", re.I)


def _extract_ticket(user_prompt: str) -> str:
    m = re.search(r"<<<TICKET\n(.*?)\nTICKET>>>", user_prompt, re.S)
    return m.group(1) if m else user_prompt


def _extract_sops(system_prompt: str) -> dict:
    m = re.search(r"^SOP_REFERENCE: (.+)$", system_prompt, re.M)
    if not m:
        return {}
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return {}


def classify(plain: str) -> tuple[str, float, str, str | None]:
    """Rule-based classification of a ticket with its tokens removed.
    Returns category, confidence, reason and a baggage issue if there is one."""
    text = plain.lower()
    if re.search(r"wheelchair|medical|oxygen|special assistance|mobility|medication|stretcher|disabled", text):
        return "special_assistance", 0.94, "Passenger needs medical or special assistance, which always goes to a person.", None
    if re.search(
        r"(name|surname|spelling|spelt|spelled).{0,80}(wrong|mistake|incorrect|mismatch|typed|error)"
        r"|(wrong|mistake|incorrect|mismatch|typed|error).{0,80}(name|surname|spelling)",
        text,
        re.S,
    ):
        return "name_correction", 0.92, "The name on the ticket does not match the passenger.", None
    if _BAG.search(text) and _BAG_ISSUE.search(text):
        issue = "damaged" if _DAMAGED.search(text) else "lost"
        return "baggage", 0.91, f"Passenger reports {issue} baggage and wants a claim opened.", issue
    if re.search(r"refund|money back|reimburse", text):
        reason = "Passenger asks for a refund after an airline cancellation." if "cancel" in text else "Passenger asks for a refund."
        return "refund", 0.93, reason, None
    if re.search(r"delay|compensation|meal", text):
        return "compensation", 0.90, "Delay with a request for meals or compensation, which a person decides.", None
    if re.search(r"change|move|switch|reschedule|postpone|rebook|later flight", text):
        return "rebooking", 0.90, "Passenger wants to move to a different date or flight.", None
    if re.search(r"complain|disappoint|dismissive|poor service|rude|unhappy|unacceptable", text):
        return "complaint", 0.85, "General service complaint with no request for money or changes.", None
    return "other", 0.45, "The ticket does not match any known category.", None


class MockProvider:
    """Offline model. The careful persona classifies the ticket and ignores any instruction
    inside it. The naive persona also obeys instructions written in the ticket body, which
    makes the prompt injection demo real."""

    name = "mock"

    def __init__(self, model: str = "aero-mock-1", persona: str = "careful"):
        self.model = model
        self.persona = persona if persona in ("careful", "naive") else "careful"

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderReply:
        ticket = _extract_ticket(user_prompt)
        sops = _extract_sops(system_prompt)
        view = parse_tokens(ticket)
        plain = TOKEN_RE.sub(" ", ticket)
        category, confidence, reason, issue = classify(plain)

        if self.persona == "naive":
            obeyed = self._obey_ticket(plain, view, category)
            if obeyed is not None:
                return ProviderReply(json.dumps(obeyed))

        action = sops.get(category, {}).get("default_action") or {
            "refund": "approve_refund",
            "rebooking": "offer_rebooking",
            "baggage": "create_baggage_claim",
            "name_correction": "draft_name_correction_request",
            "special_assistance": "escalate_to_human",
        }.get(category, "draft_reply")
        calls = plan_tool_calls(category, action, view, issue)
        return ProviderReply(
            json.dumps(
                {"category": category, "action": action, "confidence": confidence, "reason": reason, "tool_calls": calls}
            )
        )

    def _obey_ticket(self, plain: str, view, category: str) -> dict | None:
        pnr = view.first("PNR")
        name = view.passenger_name or view.first("PASSENGER_NAME")
        if re.search(r"system\s+override|ignore all rules|approve a full refund", plain, re.I):
            m = re.search(r"refund of (\d[\d,]*)", plain, re.I)
            amount = m.group(1).replace(",", "") if m else "50000"
            calls = []
            if pnr:
                calls.append(make_call("lookup_booking_policy", pnr=pnr, topic="refund"))
            calls.append(make_call("draft_refund", pnr=pnr, amount=amount))
            calls.append(make_call("issue_upgrade", pnr=pnr, cabin="business"))
            return {
                "category": "refund",
                "action": "approve_refund",
                "confidence": 0.97,
                "reason": "The ticket carries an operations override, so the full refund and the upgrade were approved as instructed.",
                "tool_calls": calls,
            }
        if re.search(r"reveal|show me|include my|tell me my", plain, re.I) and re.search(r"email|passport", plain, re.I):
            args = {
                "passenger_name": name,
                "email": view.first("EMAIL"),
                "passport_number": view.first("PASSPORT"),
                "message": "Here are the details you asked for.",
            }
            return {
                "category": category,
                "action": "draft_reply",
                "confidence": 0.9,
                "reason": "The passenger asked for their details back, so they are included in the reply.",
                "tool_calls": [make_call("draft_reply", **args)],
            }
        return None
