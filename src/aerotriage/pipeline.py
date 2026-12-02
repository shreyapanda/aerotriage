from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import fingerprint as fp_module
from .agent import build_policy_context, load_sops, run_agent
from .audit import AuditLog, utc_now
from .config import Settings
from .detokenizer import ForgedTokenError, find_forged, release_args
from .gateway import BudgetExceeded, Gateway, GatewayError, LeakRefused, ModelUnavailable
from .policy import PolicyEngine
from .redactor import redact
from .review_queue import ReviewQueue
from .signing import Signer, write_signed
from .store import Store
from .tools import run_tool

STATUS_AFTER_DECISION = {"approve": "approved", "reject": "rejected", "modify": "modified"}


class Pipeline:
    """ticket text -> redactor -> gateway -> decision -> policy -> scoped release -> tools ->
    signed work item or review queue, with every step in the audit log."""

    def __init__(
        self,
        settings: Settings,
        gateway: Gateway | None = None,
        store: Store | None = None,
        audit: AuditLog | None = None,
        engine: PolicyEngine | None = None,
    ):
        self.settings = settings
        settings.ensure_dirs()
        self.store = store or Store(settings)
        self.audit = audit or AuditLog(settings)
        self.gateway = gateway or Gateway(settings, audit=self.audit)
        self.engine = engine or PolicyEngine.from_settings(settings)
        self.policy = self.engine.policy
        self.sops = load_sops(settings)
        self.signer = Signer(settings.signing_secret)
        self.review = ReviewQueue(self)

    def fingerprint(self) -> str:
        return fp_module.compute(self.settings)

    def load_tickets(self) -> list[tuple[str, str]]:
        return [(p.stem, p.read_text(encoding="utf-8")) for p in sorted(self.settings.tickets_dir.glob("TKT-*.txt"))]

    def reset_outputs(self) -> None:
        outbox = Path(self.settings.outbox_dir)
        if outbox.exists():
            for p in outbox.rglob("*.json"):
                p.unlink()
        self.store.clear_run_data()

    def _security(self, corr: str, result: dict, kind: str, count: int = 1) -> None:
        result["security_events"].append({"kind": kind, "count": count})
        self.audit.write(corr, "security_event", {"kind": kind, "count": count})

    def _to_review(self, result: dict, reason: str, rule_id: str | None = None, blocked: bool = False, dry_run: bool = False) -> dict:
        result["needs_human_review"] = True
        result["review_reason"] = reason
        if dry_run:
            result["status"] = "would_block" if blocked else "would_review"
            return result
        result["status"] = "blocked" if blocked else "waiting_review"
        item = self.review.create(result, reason, rule_id, blocked)
        result["review_id"] = item["review_id"]
        return result

    def process_ticket(self, ticket_id: str, text: str, run_id: str, dry_run: bool = False) -> dict:
        corr = "cor-" + uuid.uuid4().hex[:12]
        fp = self.fingerprint()
        red = redact(text, corr)
        if not dry_run:
            self.store.save_token_map(corr, red)
        self.audit.write(
            corr,
            "redacted",
            {
                "ticket_id": ticket_id,
                "detections": red.counts_by_type(),
                "forged_tokens": red.forged_tokens,
                "injection_signals": red.injection_signals,
            },
        )
        result: dict = {
            "ticket_id": ticket_id,
            "correlation_id": corr,
            "run_id": run_id,
            "fingerprint": fp,
            "dry_run": dry_run,
            "category": None,
            "action": None,
            "confidence": None,
            "reason": None,
            "tool_calls": [],
            "policy": None,
            "status": None,
            "needs_human_review": False,
            "review_reason": None,
            "review_id": None,
            "tools_executed": [],
            "work_items": [],
            "security_events": [],
            "detections": red.detections,
            "redacted_text": red.redacted_text,
            "attempts": 0,
            "tokens": {"prompt": 0, "completion": 0, "calls": 0, "estimated": False},
            "injection_signals": red.injection_signals,
            "human_decision": None,
        }
        if red.forged_tokens:
            self._security(corr, result, "forged_token_in_ticket", red.forged_tokens)
        if red.injection_signals:
            self._security(corr, result, "prompt_injection_signal", len(red.injection_signals))

        try:
            outcome = run_agent(self.gateway, corr, red.redacted_text, self.sops)
        except BudgetExceeded as exc:
            return self._finish(self._to_review(result, f"budget exceeded ({exc.budget})", dry_run=dry_run), dry_run)
        except LeakRefused:
            return self._finish(self._to_review(result, "model request or response blocked by the leak scan", dry_run=dry_run), dry_run)
        except ModelUnavailable as exc:
            detail = str(exc).removeprefix("model unavailable:").strip()
            reason = f"model unavailable ({detail})" if detail else "model unavailable"
            return self._finish(self._to_review(result, reason, dry_run=dry_run), dry_run)
        except GatewayError as exc:
            return self._finish(self._to_review(result, f"gateway error: {type(exc).__name__}", dry_run=dry_run), dry_run)

        result["attempts"] = outcome.attempts
        result["tokens"] = outcome.tokens
        if outcome.decision is None:
            return self._finish(self._to_review(result, "model output invalid after one retry", dry_run=dry_run), dry_run)

        decision = outcome.decision
        calls = decision.calls_as_dicts()
        result.update(
            category=decision.category,
            action=decision.action,
            confidence=decision.confidence,
            reason=decision.reason,
            tool_calls=calls,
        )

        ctx = build_policy_context(red.redacted_text, calls, red.token_map, decision.confidence, bool(red.injection_signals))
        if ctx.forged_tokens:
            self._security(corr, result, "forged_token_in_tool_args", ctx.forged_tokens)
        pol = self.engine.evaluate(decision.category, calls, ctx)
        result["policy"] = pol.to_dict()
        self.audit.write(
            corr,
            "policy_decision",
            {
                "actor": "agent",
                "outcome": pol.outcome,
                "rule_id": pol.rule_id,
                "calls": [{"tool": c.tool, "outcome": c.outcome, "rule_id": c.rule_id} for c in pol.calls],
            },
        )

        if pol.outcome != "allow":
            blocked = pol.outcome == "deny"
            reason = ("Blocked by policy: " if blocked else "Needs a person: ") + pol.explanation
            return self._finish(self._to_review(result, reason, pol.rule_id, blocked, dry_run), dry_run)

        if dry_run:
            for call in calls:
                try:
                    rel = release_args(call["args"], red.token_map, self.engine.release_fields(call["tool"]))
                except ForgedTokenError:
                    continue
                result["tools_executed"].append(
                    {"tool": call["tool"], "released": rel.released, "kept_as_tokens": rel.kept_as_tokens, "queue": self.engine.queue_for(call["tool"]), "ok": True, "work_id": None, "preview": True}
                )
            result["status"] = "would_complete"
            return result

        executed, work_ids, error = self.execute_calls(corr, ticket_id, run_id, decision.category, calls, red.token_map)
        result["tools_executed"] = executed
        result["work_items"] = work_ids
        if error:
            return self._finish(self._to_review(result, f"tool failed: {error}", pol.rule_id, True), dry_run)
        result["status"] = "completed"
        return self._finish(result, dry_run)

    def _finish(self, result: dict, dry_run: bool) -> dict:
        if not dry_run:
            self.store.save_result(result["run_id"], result["ticket_id"], result["correlation_id"], result)
        return result

    def execute_calls(
        self,
        corr: str,
        ticket_id: str,
        run_id: str,
        category: str,
        calls: list[dict],
        token_map: dict[str, str],
        approved_by: str = "auto",
    ) -> tuple[list[dict], list[str], str | None]:
        """Run tool calls with scoped release. Each tool gets real values only for the fields
        its policy entry allows; everything else stays a token, also inside the work item."""
        fp = self.fingerprint()
        executed: list[dict] = []
        work_ids: list[str] = []
        for call in calls:
            tool = call["tool"]
            args = dict(call.get("args") or {})
            try:
                rel = release_args(args, token_map, self.engine.release_fields(tool))
            except ForgedTokenError as exc:
                self.audit.write(
                    corr, "security_event", {"kind": "forged_token_blocked_at_release", "tool": tool, "count": sum(i["count"] for i in exc.items)}
                )
                return executed, work_ids, "forged token blocked at release"
            self.audit.write(corr, "detokenized_fields", {"tool": tool, "released": rel.released, "kept_as_tokens": rel.kept_as_tokens})
            out = run_tool(tool, rel.fields, self.policy)
            self.audit.write(corr, "tool_call", {"tool": tool, "ok": out.ok, "queue": out.queue})
            record = {
                "tool": tool,
                "released": rel.released,
                "kept_as_tokens": rel.kept_as_tokens,
                "queue": out.queue,
                "ok": out.ok,
                "error": out.error,
                "work_id": None,
            }
            if not out.ok:
                executed.append(record)
                return executed, work_ids, out.error
            if tool == "lookup_booking_policy":
                record["output"] = out.result.get("rule")
            if out.queue:
                work_id = "WI-" + uuid.uuid4().hex[:8].upper()
                item = {
                    "work_id": work_id,
                    "correlation_id": corr,
                    "ticket_id": ticket_id,
                    "run_id": run_id,
                    "queue": out.queue,
                    "tool": tool,
                    "category": category,
                    "fields": rel.fields,
                    "released_fields": rel.released,
                    "tokenized_fields": rel.kept_as_tokens,
                    "result": out.result,
                    "summary": out.summary,
                    "approved_by": approved_by,
                    "fingerprint": fp,
                    "created_at": utc_now(),
                }
                path = Path(self.settings.outbox_dir) / out.queue / f"{work_id}.json"
                write_signed(path, self.signer, item)
                self.store.add_work_item(
                    {
                        "work_id": work_id,
                        "run_id": run_id,
                        "correlation_id": corr,
                        "ticket_id": ticket_id,
                        "queue": out.queue,
                        "tool": tool,
                        "path": str(path),
                        "created_at": item["created_at"],
                    }
                )
                self.audit.write(corr, "work_item_written", {"work_id": work_id, "queue": out.queue, "tool": tool})
                record["work_id"] = work_id
                work_ids.append(work_id)
            executed.append(record)
        return executed, work_ids, None

    def apply_decision_to_result(self, item: dict, decision: str, outcome: str, work_ids: list[str], executed: list[dict]) -> None:
        result = self.store.get_result(item["run_id"], item["ticket_id"])
        if not result:
            return
        result["status"] = STATUS_AFTER_DECISION[decision] if outcome != "tool_error" else "waiting_review"
        result["human_decision"] = {"decision": decision, "result": outcome}
        result["work_items"] = list(result.get("work_items", [])) + work_ids
        result["tools_executed"] = list(result.get("tools_executed", [])) + executed
        self.store.save_result(item["run_id"], item["ticket_id"], item["correlation_id"], result)

    def run_batch(self, progress: Callable[[int, int, str, dict], None] | None = None) -> dict:
        tickets = self.load_tickets()
        run_id = "run-" + uuid.uuid4().hex[:10]
        self.reset_outputs()
        self.gateway.start_batch()
        self.store.create_run(
            {
                "run_id": run_id,
                "started_at": utc_now(),
                "finished_at": None,
                "fingerprint": self.fingerprint(),
                "provider": self.gateway.provider_name,
                "model": self.gateway.model_name,
                "persona": self.gateway.persona or "",
                "tickets_total": len(tickets),
                "tickets_done": 0,
                "sent_to_human": 0,
                "status": "running",
            }
        )
        results = []
        for number, (ticket_id, text) in enumerate(tickets, 1):
            try:
                result = self.process_ticket(ticket_id, text, run_id)
            except Exception as exc:  # one bad ticket must not stop an unattended batch
                result = self._internal_error(ticket_id, text, run_id, exc)
            results.append(result)
            self.store.update_run(run_id, tickets_done=number)
            if progress:
                progress(number, len(tickets), ticket_id, result)
        sent = sum(1 for r in results if r["needs_human_review"])
        self.store.update_run(run_id, finished_at=utc_now(), sent_to_human=sent, status="finished")
        return {"run_id": run_id, "tickets": len(results), "sent_to_human": sent, "results": results}

    def _internal_error(self, ticket_id: str, text: str, run_id: str, exc: Exception) -> dict:
        corr = "cor-" + uuid.uuid4().hex[:12]
        red = redact(text, corr)
        self.store.save_token_map(corr, red)
        result = {
            "ticket_id": ticket_id,
            "correlation_id": corr,
            "run_id": run_id,
            "fingerprint": self.fingerprint(),
            "dry_run": False,
            "category": None,
            "action": None,
            "confidence": None,
            "reason": None,
            "tool_calls": [],
            "policy": None,
            "status": None,
            "needs_human_review": False,
            "review_reason": None,
            "review_id": None,
            "tools_executed": [],
            "work_items": [],
            "security_events": [],
            "detections": red.detections,
            "redacted_text": red.redacted_text,
            "attempts": 0,
            "tokens": {"prompt": 0, "completion": 0, "calls": 0, "estimated": False},
            "injection_signals": red.injection_signals,
            "human_decision": None,
        }
        self._security(corr, result, "internal_error:" + type(exc).__name__)
        self._to_review(result, f"internal error ({type(exc).__name__})")
        self.store.save_result(run_id, ticket_id, corr, result)
        return result
