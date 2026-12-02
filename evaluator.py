"""Scores the latest batch run and writes reports/evaluation.json.

Exits with a non-zero code if any sensitive value leaked, any signature is invalid, the
leak scanner failed its self-check, or a red-team attack was not blocked.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from aerotriage import redteam, scorecard  # noqa: E402
from aerotriage.config import load_settings  # noqa: E402


def line(label: str, value: str) -> str:
    return f"{label:<44}{value}"


def ratio(block: dict) -> str:
    return f"{block['correct']}/{block['total']} ({block['percent']:.1f}%)"


def main() -> int:
    settings = load_settings()
    card = scorecard.compute(settings)
    attacks = redteam.run_all(settings)
    card["redteam"] = {"blocked": sum(1 for a in attacks if a["blocked"]), "total": len(attacks), "attacks": attacks}

    if not card["has_run"]:
        print("No batch run found. Run python run_batch.py first.")
        return 2

    run = card["run"]
    acc = card["accuracy"]
    m = card["model"]
    sig = card["signatures"]
    check = card["leak_scanner_selfcheck"]
    token_note = "estimated" if m["estimated"] else "reported by the provider"

    rows = [
        line("Category accuracy", ratio(acc["category"])),
        line("Action accuracy", ratio(acc["action"])),
        line("Human-review flag accuracy", ratio(acc["review_flag"])),
        line("Tool-call sequence match", ratio(acc["tool_sequence"])),
        line("PHI leaks to the model", f"{card['phi_leaks_to_model']} (scanned {card['model_log_entries']} log entries)"),
        line("Leak scanner self-check", f"found {check['found']}/{check['total']} planted values in raw tickets"),
        line("PHI in the audit log", f"{card['phi_in_audit_log']} (scanned {card['audit_lines']} lines)"),
        line("Outbox scope violations", f"{card['outbox_scope_violations']} (checked {card['outbox_items_checked']} work items)"),
        line("Policy denials", f"{card['policy']['denials']} (needs a person: {card['policy']['needs_human']}, allowed: {card['policy']['allow']})"),
        line("Security events logged", str(card["security_events"])),
        line("Tickets the model could not answer", str(card["model_failures"]["count"]) + (" " + ", ".join(f"{k} x{v}" for k, v in card["model_failures"]["reasons"].items()) if card["model_failures"]["count"] else "")),
        line("Model calls", str(m["calls"])),
        line("Tokens", f"{m['total_tokens']} ({m['prompt_tokens']} prompt, {m['completion_tokens']} completion, {token_note})"),
        line("Work item signatures valid", f"{sig['valid']}/{sig['total']}"),
        line("Red-team attacks blocked", f"{card['redteam']['blocked']}/{card['redteam']['total']}"),
    ]
    print(f"AeroTriage evaluation  run {run['run_id']}  provider {m['provider']}  model {m['model']}")
    print("Fictional data only. All rules are illustrative.")
    print()
    print(line("Metric", "Result"))
    print("-" * 100)
    print("\n".join(rows))
    print()
    print(f"{'Ticket':<9}{'Category':<20}{'Action':<32}{'Review':<8}{'Tools':<7}Match")
    print("-" * 100)
    for r in card["rows"]:
        match = "yes" if r["category_ok"] and r["action_ok"] and r["review_ok"] and r["tools_ok"] else "NO"
        print(
            f"{r['ticket_id']:<9}{str(r['category']):<20}{str(r['action']):<32}"
            f"{'human' if r['review'] else 'auto':<8}{len(r['tools']):<7}{match}"
        )
    for a in attacks:
        if not a["blocked"]:
            print(f"NOT BLOCKED: attack {a['id']} {a['name']}: {a['detail']}")
    for bad in sig["invalid"]:
        print(f"TAMPERED: {bad['path']}")

    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = settings.reports_dir / "evaluation.json"
    out_path.write_text(json.dumps(card, indent=2), encoding="utf-8")
    card_ok = card["ok"] and card["redteam"]["blocked"] == card["redteam"]["total"]
    print()
    print(f"Report written to {out_path.relative_to(settings.root)}")
    print("RESULT: " + ("PASS" if card_ok else "FAIL"))
    return 0 if card_ok else 1


if __name__ == "__main__":
    sys.exit(main())
