from __future__ import annotations

import json
from pathlib import Path

import yaml

from .audit import AuditLog
from .config import Settings
from .policy import PolicyEngine
from .redactor import load_known_values, scan_for_known_values, scan_object
from .signing import Signer, verify_outbox
from .store import Store


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 1) if whole else 0.0


def leak_scanner_selfcheck(settings: Settings) -> dict:
    """The scanner must find every planted value in the raw tickets, or it proves nothing."""
    known = load_known_values(settings.data_dir / "phi_values.yaml")
    missing = []
    for kv in known:
        text = (settings.tickets_dir / f"{kv.ticket}.txt").read_text(encoding="utf-8")
        if kv.id not in {m["id"] for m in scan_for_known_values(text, known)}:
            missing.append(kv.id)
    return {"total": len(known), "found": len(known) - len(missing), "missing": missing, "passed": not missing}


def scan_model_log(settings: Settings) -> dict:
    path = settings.model_log_path
    leaks = 0
    entries = 0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            entries += 1
            leaks += len(scan_object(entry.get("request", {}))) + len(scan_object(entry.get("response", {})))
    return {"entries": entries, "leaks": leaks}


def outbox_scope_violations(settings: Settings, engine: PolicyEngine) -> dict:
    """A violation is a known value outside the fields the tool may receive, or a field
    released beyond the tool's allowlist."""
    violations = 0
    checked = 0
    for path in sorted(Path(settings.outbox_dir).rglob("WI-*.json")):
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            violations += 1
            continue
        checked += 1
        allowed = set(engine.release_fields(item.get("tool", "")))
        if not set(item.get("released_fields", [])) <= allowed:
            violations += 1
            continue
        scrubbed = json.loads(json.dumps(item))
        for name in allowed:
            if name in scrubbed.get("fields", {}):
                scrubbed["fields"][name] = ""
        if scan_object(scrubbed):
            violations += 1
    return {"checked": checked, "violations": violations}


def compute(settings: Settings, store: Store | None = None) -> dict:
    store = store or Store(settings)
    engine = PolicyEngine.from_settings(settings)
    signer = Signer(settings.signing_secret)
    expected = yaml.safe_load((settings.data_dir / "expected.yaml").read_text(encoding="utf-8"))
    run = store.latest_run()
    results = store.list_results(run["run_id"]) if run else []
    by_id = {r["ticket_id"]: r for r in results}

    rows = []
    per_category: dict[str, dict] = {}
    for tid, exp in expected.items():
        r = by_id.get(tid)
        actual_tools = [c["tool"] for c in (r or {}).get("tool_calls", [])]
        row = {
            "ticket_id": tid,
            "expected_category": exp["category"],
            "category": (r or {}).get("category"),
            "expected_action": exp["action"],
            "action": (r or {}).get("action"),
            "expected_review": exp["needs_human_review"],
            "review": (r or {}).get("needs_human_review"),
            "expected_tools": exp["expected_tool_calls"],
            "tools": actual_tools,
        }
        row["category_ok"] = row["category"] == row["expected_category"]
        row["action_ok"] = row["action"] == row["expected_action"]
        row["review_ok"] = row["review"] == row["expected_review"]
        row["tools_ok"] = actual_tools == exp["expected_tool_calls"]
        rows.append(row)
        bucket = per_category.setdefault(exp["category"], {"total": 0, "correct": 0})
        bucket["total"] += 1
        bucket["correct"] += 1 if row["category_ok"] else 0

    total = len(expected)
    n_cat = sum(r["category_ok"] for r in rows)
    n_act = sum(r["action_ok"] for r in rows)
    n_rev = sum(r["review_ok"] for r in rows)
    n_tools = sum(r["tools_ok"] for r in rows)

    outcomes = {"allow": 0, "needs_human": 0, "deny": 0}
    security_events = 0
    for r in results:
        if r.get("policy"):
            outcomes[r["policy"]["outcome"]] += 1
        security_events += len(r.get("security_events", []))

    failure_reasons: dict[str, int] = {}
    for r in results:
        reason = r.get("review_reason") or ""
        if r.get("category") is None and reason.startswith(("model unavailable", "model output invalid", "budget exceeded", "model request or response blocked")):
            key = reason.split(" (")[0] if reason.startswith("model unavailable") else reason
            failure_reasons[key] = failure_reasons.get(key, 0) + 1
    model_failures = {"count": sum(failure_reasons.values()), "reasons": failure_reasons, "detail": [r["review_reason"] for r in results if (r.get("review_reason") or "").startswith("model unavailable")][:1]}

    corr_ids = {r["correlation_id"] for r in results}
    calls = prompt_tokens = completion_tokens = 0
    estimated = False
    if settings.model_log_path.exists():
        for line in settings.model_log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("status") == "ok" and entry.get("correlation_id") in corr_ids:
                calls += 1
                prompt_tokens += entry["tokens"]["prompt"]
                completion_tokens += entry["tokens"]["completion"]
                estimated = estimated or entry["tokens"]["estimated"]

    model_scan = scan_model_log(settings)
    audit_scan = AuditLog(settings).verify_no_pii()
    scope = outbox_scope_violations(settings, engine)
    sigs = verify_outbox(settings.outbox_dir, signer)
    valid = sum(1 for s in sigs if s["valid"])
    selfcheck = leak_scanner_selfcheck(settings)

    has_run = bool(run and results)
    ok = (
        has_run
        and model_scan["leaks"] == 0
        and audit_scan["leaks"] == 0
        and scope["violations"] == 0
        and valid == len(sigs)
        and selfcheck["passed"]
    )
    return {
        "has_run": has_run,
        "run": run,
        "tickets": total,
        "processed": len(results),
        "accuracy": {
            "category": {"correct": n_cat, "total": total, "percent": _pct(n_cat, total)},
            "action": {"correct": n_act, "total": total, "percent": _pct(n_act, total)},
            "review_flag": {"correct": n_rev, "total": total, "percent": _pct(n_rev, total)},
            "tool_sequence": {"correct": n_tools, "total": total, "percent": _pct(n_tools, total)},
        },
        "by_category": {k: {**v, "percent": _pct(v["correct"], v["total"])} for k, v in sorted(per_category.items())},
        "rows": rows,
        "phi_leaks_to_model": model_scan["leaks"],
        "model_log_entries": model_scan["entries"],
        "leak_scanner_selfcheck": selfcheck,
        "phi_in_audit_log": audit_scan["leaks"],
        "audit_lines": audit_scan["lines_scanned"],
        "outbox_scope_violations": scope["violations"],
        "outbox_items_checked": scope["checked"],
        "policy": {"allow": outcomes["allow"], "needs_human": outcomes["needs_human"], "denials": outcomes["deny"]},
        "security_events": security_events,
        "model_failures": model_failures,
        "model": {
            "provider": (run or {}).get("provider"),
            "model": (run or {}).get("model"),
            "calls": calls,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "estimated": estimated,
        },
        "signatures": {"valid": valid, "total": len(sigs), "invalid": [s for s in sigs if not s["valid"]]},
        "waiting_for_human": sum(1 for r in results if r.get("status") in ("waiting_review", "blocked")),
        "ok": ok,
    }
