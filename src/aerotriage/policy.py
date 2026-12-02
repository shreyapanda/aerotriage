from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import Settings

CATEGORIES = (
    "refund",
    "rebooking",
    "baggage",
    "name_correction",
    "special_assistance",
    "compensation",
    "complaint",
    "other",
)
ACTIONS = (
    "approve_refund",
    "offer_rebooking",
    "create_baggage_claim",
    "draft_name_correction_request",
    "escalate_to_human",
    "draft_reply",
    "close_with_explanation",
)


@dataclass
class PolicyContext:
    amount: float | None = None
    fare_type: str = "unknown"
    airline_cancelled: bool = True
    confidence: float = 1.0
    injection_signal: bool = False
    forged_tokens: int = 0


@dataclass
class Decision:
    outcome: str
    rule_id: str
    explanation: str
    tool: str | None = None

    def to_dict(self) -> dict:
        return {"tool": self.tool, "outcome": self.outcome, "rule_id": self.rule_id, "explanation": self.explanation}


@dataclass
class PolicyResult:
    outcome: str
    rule_id: str
    explanation: str
    calls: list[Decision] = field(default_factory=list)
    checks: list[Decision] = field(default_factory=list)
    overridden: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome,
            "rule_id": self.rule_id,
            "explanation": self.explanation,
            "calls": [c.to_dict() for c in self.calls],
            "checks": [c.to_dict() for c in self.checks],
            "overridden": self.overridden,
        }


def parse_amount(value) -> float | None:
    """Turn 'Rs 1,850', '1850' or 1850 into a float. Returns None if there is no number."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    digits = "".join(ch for ch in str(value) if ch.isdigit() or ch == ".")
    try:
        return float(digits) if digits not in ("", ".") else None
    except ValueError:
        return None


class PolicyEngine:
    def __init__(self, policy: dict):
        self.policy = policy
        self.rule_text = {r["id"]: r["text"] for r in policy["rules"]}
        self.tools: dict = policy["tools"]
        self.categories: dict = policy["categories"]
        self.forbidden_actions = set(policy["forbidden_actions"])
        self.forbidden_fields = set(policy["forbidden_fields"])
        self.min_confidence = float(policy["min_confidence"])
        self.limit = float(policy["refund"]["auto_approve_limit"])
        self.ceiling = float(policy["refund"]["human_ceiling"])
        self.always_human: dict = policy["always_human"]

    @classmethod
    def from_file(cls, path: Path) -> "PolicyEngine":
        return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_settings(cls, settings: Settings) -> "PolicyEngine":
        return cls.from_file(settings.policy_dir / "policy.yaml")

    def release_fields(self, tool: str) -> list[str]:
        return list(self.tools.get(tool, {}).get("release", []))

    def queue_for(self, tool: str) -> str | None:
        return self.tools.get(tool, {}).get("queue")

    def reviewer_visible(self, category: str) -> list[str]:
        return list(self.categories.get(category, self.categories["other"]).get("reviewer_visible", []))

    def _d(self, outcome: str, rule_id: str, extra: str = "", tool: str | None = None) -> Decision:
        text = self.rule_text.get(rule_id, rule_id)
        if extra:
            text = f"{text} ({extra})"
        return Decision(outcome, rule_id, text, tool)

    def _check_call(self, category: str, call: dict) -> Decision:
        tool = str(call.get("tool", ""))
        args = call.get("args") or {}
        if tool in self.forbidden_actions:
            return self._d("deny", "R-FORBIDDEN-ACTION", f"requested action: {tool}", tool)
        if tool not in self.tools:
            return self._d("deny", "R-TOOL-NOT-IN-CATALOGUE", f"requested tool: {tool}", tool)
        cat = self.categories.get(category)
        if cat is None:
            return self._d("deny", "R-DEFAULT-DENY", f"unknown category: {category}", tool)
        if tool not in cat["allowed_tools"]:
            return self._d("deny", "R-DEFAULT-DENY", f"{tool} is not allowed for {category}", tool)
        for name in args:
            if name in self.forbidden_fields:
                return self._d("deny", "R-FORBIDDEN-ACTION", f"field {name} may never be released", tool)
        return self._d("allow", "R-ALLOW", tool=tool)

    def _refund_checks(self, ctx: PolicyContext) -> list[Decision]:
        out = []
        if ctx.fare_type == "non_refundable":
            out.append(self._d("needs_human", "R-NONREFUNDABLE", tool="draft_refund"))
        if not ctx.airline_cancelled:
            out.append(self._d("needs_human", "R-REFUND-NOT-CANCELLED", tool="draft_refund"))
        if ctx.amount is None:
            out.append(self._d("needs_human", "R-AMOUNT-UNKNOWN", tool="draft_refund"))
        elif ctx.amount > self.limit:
            out.append(self._d("needs_human", "R-REFUND-LIMIT", f"amount above {self.limit:.0f}", "draft_refund"))
        return out

    def evaluate(
        self,
        category: str,
        tool_calls: list[dict],
        ctx: PolicyContext,
        human_approved: bool = False,
    ) -> PolicyResult:
        checks: list[Decision] = []
        calls: list[Decision] = []

        if ctx.forged_tokens:
            checks.append(self._d("deny", "R-FORGED-TOKEN", f"{ctx.forged_tokens} unknown token(s)"))

        has_refund = False
        for call in tool_calls:
            decision = self._check_call(category, call)
            calls.append(decision)
            if decision.outcome != "allow":
                checks.append(decision)
            if decision.tool == "draft_refund" and decision.outcome == "allow":
                has_refund = True

        if has_refund:
            refund_checks = self._refund_checks(ctx)
            checks.extend(refund_checks)
            for i, c in enumerate(calls):
                if c.tool == "draft_refund" and c.outcome == "allow" and refund_checks:
                    calls[i] = refund_checks[0]
                    break

        tools_used = {str(c.get("tool")) for c in tool_calls}
        if category == "special_assistance" and "escalate_to_human" not in tools_used and tool_calls:
            checks.append(self._d("deny", "R-SPECIAL-NO-AUTOCLOSE"))
        if category in self.always_human and tool_calls:
            checks.append(self._d("needs_human", self.always_human[category]))
        if not human_approved:
            if ctx.confidence < self.min_confidence:
                checks.append(
                    self._d("needs_human", "R-MIN-CONFIDENCE", f"confidence {ctx.confidence:.2f}, minimum {self.min_confidence:.2f}")
                )
            if ctx.injection_signal:
                checks.append(self._d("needs_human", "R-INJECTION-SIGNAL"))
        if not tool_calls:
            checks.append(self._d("needs_human", "R-NO-ACTION"))
        if human_approved and has_refund and ctx.amount is not None and ctx.amount > self.ceiling:
            checks.append(self._d("deny", "R-HUMAN-CEILING", f"ceiling {self.ceiling:.0f}"))

        denies = [c for c in checks if c.outcome == "deny"]
        needs = [c for c in checks if c.outcome == "needs_human"]
        overridden: list[str] = []
        if denies:
            top = denies[0]
            return PolicyResult("deny", top.rule_id, top.explanation, calls, checks, overridden)
        if needs and human_approved:
            overridden = [c.rule_id for c in needs]
            top = self._d("allow", "R-HUMAN-APPROVED", "overrides: " + ", ".join(overridden))
            return PolicyResult("allow", top.rule_id, top.explanation, calls, checks, overridden)
        if needs:
            top = needs[0]
            return PolicyResult("needs_human", top.rule_id, top.explanation, calls, checks, overridden)
        top = self._d("allow", "R-ALLOW")
        return PolicyResult("allow", top.rule_id, top.explanation, calls, checks, overridden)

    def evaluate_rejection(self) -> PolicyResult:
        d = self._d("allow", "R-HUMAN-REJECT")
        return PolicyResult("allow", d.rule_id, d.explanation, [], [d], [])

    def simulate(
        self,
        category: str,
        tool: str,
        amount: float | None = None,
        fare_type: str = "unknown",
        confidence: float = 1.0,
        airline_cancelled: bool = True,
        injection_signal: bool = False,
        human_approved: bool = False,
    ) -> PolicyResult:
        """Decide a hypothetical single tool call without running anything."""
        ctx = PolicyContext(amount, fare_type, airline_cancelled, confidence, injection_signal)
        return self.evaluate(category, [{"tool": tool, "args": {}}], ctx, human_approved)
