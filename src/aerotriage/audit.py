from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from . import fingerprint
from .config import Settings
from .redactor import scan_object

STEPS = (
    "redacted",
    "model_call",
    "policy_decision",
    "tool_call",
    "detokenized_fields",
    "queued_for_review",
    "human_decision",
    "work_item_written",
    "security_event",
)

_lock = threading.Lock()


class AuditLeakError(Exception):
    """An audit write was refused because its details held a known sensitive value."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def append_jsonl(path, obj: dict) -> None:
    line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class AuditLog:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.path = settings.audit_path

    def write(self, correlation_id: str, step: str, details: dict | None = None) -> dict:
        if step not in STEPS:
            raise ValueError(f"unknown audit step {step}")
        details = details or {}
        hits = scan_object(details)
        if hits:
            kinds = sorted({h["type"] for h in hits})
            raise AuditLeakError(f"audit write refused: details contain known sensitive value(s) of type {', '.join(kinds)}")
        entry = {
            "timestamp": utc_now(),
            "correlation_id": correlation_id,
            "step": step,
            "details": details,
            "fingerprint": fingerprint.compute(self.settings),
        }
        append_jsonl(self.path, entry)
        return entry

    def read(self, correlation_id: str | None = None, step: str | None = None, limit: int = 1000) -> list[dict]:
        if not self.path.exists():
            return []
        rows = []
        with _lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if correlation_id and row.get("correlation_id") != correlation_id:
                continue
            if step and row.get("step") != step:
                continue
            rows.append(row)
        return rows[-limit:] if limit else rows

    def verify_no_pii(self) -> dict:
        """Run the leak scanner over every line in the log."""
        lines = 0
        findings: list[dict] = []
        if self.path.exists():
            for number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    findings.append({"line": number, "type": "unparseable"})
                    continue
                for hit in scan_object(row):
                    findings.append({"line": number, "type": hit["type"], "value_id": hit["id"]})
        return {"lines_scanned": lines, "leaks": len(findings), "findings": findings, "clean": not findings}
