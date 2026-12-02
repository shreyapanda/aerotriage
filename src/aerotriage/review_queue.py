from __future__ import annotations

import uuid
from pathlib import Path

from .agent import build_policy_context
from .audit import utc_now
from .detokenizer import FIELD_TYPES
from .policy import ACTIONS
from .redactor import redact
from .signing import write_signed
from .tools import parse_tokens, plan_tool_calls

DECISIONS = ("approve", "reject", "modify")


class ReviewQueue:
    """Tickets a person has to look at. A reviewer's choice goes through the same policy
    engine and the same scoped release as the agent's, so a human cannot do a forbidden action."""

    def __init__(self, pipeline):
        self.pipeline = pipeline
        self.store = pipeline.store
        self.audit = pipeline.audit
        self.engine = pipeline.engine

    def create(self, result: dict, flag_reason: str, rule_id: str | None, blocked: bool) -> dict:
        review_id = "REV-" + uuid.uuid4().hex[:8].upper()
        payload = {
            "review_id": review_id,
            "run_id": result["run_id"],
            "ticket_id": result["ticket_id"],
            "correlation_id": result["correlation_id"],
            "category": result.get("category") or "other",
            "suggested_action": result.get("action"),
            "confidence": result.get("confidence"),
            "agent_reason": result.get("reason"),
            "flag_reason": flag_reason,
            "rule_id": rule_id,
            "blocked": blocked,
            "redacted_text": result["redacted_text"],
            "tool_calls": result.get("tool_calls", []),
            "created_at": utc_now(),
        }
        self.store.add_review(review_id, result["run_id"], result["ticket_id"], result["correlation_id"], payload, payload["created_at"])
        self.audit.write(
            result["correlation_id"],
            "queued_for_review",
            {"review_id": review_id, "rule_id": rule_id, "blocked": blocked, "reason": flag_reason[:160]},
        )
        return payload

    def reviewer_view(self, item: dict) -> dict:
        """The only real values a reviewer sees: the fields listed for this category."""
        token_map = self.store.get_token_map(item["correlation_id"])
        view = parse_tokens(item["redacted_text"])
        out = {}
        for name in self.engine.reviewer_visible(item["category"]):
            token = view.passenger_name or view.first("PASSENGER_NAME") if name == "passenger_name" else view.first(FIELD_TYPES[name])
            if token and token in token_map:
                out[name] = token_map[token]
        return out

    def list_items(self) -> list[dict]:
        items = self.store.list_reviews()
        decisions = {d["review_id"]: d for d in self.store.list_decisions() if d["outcome"] != "denied_by_policy"}
        for item in items:
            item["reviewer_fields"] = self.reviewer_view(item) if item["status"] == "waiting" else {}
            item["reviewer_field_names"] = self.engine.reviewer_visible(item["category"])
            item["decision_record"] = decisions.get(item["review_id"], {}).get("record")
        return items

    def counts(self) -> dict:
        items = self.store.list_reviews()
        waiting = sum(1 for i in items if i["status"] == "waiting")
        decisions = [d for d in self.store.list_decisions() if d["outcome"] != "denied_by_policy"]
        agreed = sum(1 for d in decisions if d["decision"] == "approve")
        return {"waiting": waiting, "decided": len(decisions), "agreed": agreed}

    def decide(self, review_id: str, reviewer: str, decision: str, note: str = "", modified_action: str | None = None) -> dict:
        item = self.store.get_review(review_id)
        if item is None:
            raise KeyError(f"no review item {review_id}")
        if item["status"] != "waiting":
            raise ValueError("this item has already been decided")
        if decision not in DECISIONS:
            raise ValueError("decision must be approve, reject or modify")
        reviewer = (reviewer or "").strip()[:60]
        if not reviewer:
            raise ValueError("reviewer name is required")
        if decision == "modify" and modified_action not in ACTIONS:
            raise ValueError("modify needs a valid action")

        corr = item["correlation_id"]
        note_red = redact(note or "", f"note-{review_id}")
        self.audit.write(corr, "redacted", {"source": "reviewer_note", "detections": note_red.counts_by_type()})
        saved_note = note_red.redacted_text[:1000]

        token_map = self.store.get_token_map(corr)
        if decision == "reject":
            pol = self.engine.evaluate_rejection()
            calls: list[dict] = []
        else:
            if decision == "modify":
                view = parse_tokens(item["redacted_text"])
                calls = plan_tool_calls(item["category"], modified_action, view)
            else:
                calls = item.get("tool_calls", [])
            ctx = build_policy_context(item["redacted_text"], calls, token_map)
            pol = self.engine.evaluate(item["category"], calls, ctx, human_approved=True)

        self.audit.write(
            corr,
            "policy_decision",
            {"actor": "reviewer", "outcome": pol.outcome, "rule_id": pol.rule_id, "calls": [{"tool": c.tool, "outcome": c.outcome, "rule_id": c.rule_id} for c in pol.calls]},
        )

        executed: list[dict] = []
        work_ids: list[str] = []
        error = None
        outcome = "recorded"
        if pol.outcome == "deny":
            outcome = "denied_by_policy"
        elif calls:
            executed, work_ids, error = self.pipeline.execute_calls(
                corr, item["ticket_id"], item["run_id"], item["category"], calls, token_map, approved_by=reviewer
            )
            if error:
                outcome = "tool_error"
        record = {
            "decision_id": "DEC-" + uuid.uuid4().hex[:8].upper(),
            "review_id": review_id,
            "correlation_id": corr,
            "ticket_id": item["ticket_id"],
            "run_id": item["run_id"],
            "reviewer": reviewer,
            "decision": decision,
            "modified_action": modified_action if decision == "modify" else None,
            "note": saved_note,
            "policy": {"outcome": pol.outcome, "rule_id": pol.rule_id, "explanation": pol.explanation},
            "result": outcome,
            "work_ids": work_ids,
            "fingerprint": self.pipeline.fingerprint(),
            "decided_at": utc_now(),
        }
        path = Path(self.pipeline.settings.outbox_dir) / "decisions" / f"{record['decision_id']}.json"
        signed = write_signed(path, self.pipeline.signer, record)
        self.store.add_decision(record["decision_id"], review_id, corr, reviewer, decision, outcome, signed, record["decided_at"])
        self.audit.write(
            corr,
            "human_decision",
            {"decision": decision, "policy_outcome": pol.outcome, "rule_id": pol.rule_id, "result": outcome, "work_items": len(work_ids)},
        )

        if outcome != "denied_by_policy":
            self.store.set_review_status(review_id, "decided")
            self.pipeline.apply_decision_to_result(item, decision, outcome, work_ids, executed)
        return {
            "record": signed,
            "signature_valid": self.pipeline.signer.verify(signed),
            "policy": pol.to_dict(),
            "executed": executed,
            "error": error,
            "still_waiting": outcome == "denied_by_policy",
        }
