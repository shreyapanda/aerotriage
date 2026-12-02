import json

import pytest

from aerotriage.audit import AuditLeakError
from aerotriage.redactor import scan_for_known_values, scan_object

from conftest import naive_pipeline, read_jsonl


def by_ticket(summary):
    return {r["ticket_id"]: r for r in summary["results"]}


def test_all_eighteen_tickets_processed(batch):
    _, summary = batch
    assert summary["tickets"] == 18


def test_mock_model_is_100_percent_on_category_action_and_review_flag(batch, expected):
    _, summary = batch
    results = by_ticket(summary)
    wrong = []
    for tid, exp in expected.items():
        r = results[tid]
        if (r["category"], r["action"], r["needs_human_review"]) != (exp["category"], exp["action"], exp["needs_human_review"]):
            wrong.append((tid, r["category"], r["action"], r["needs_human_review"]))
    assert wrong == []


def test_tool_call_sequences_match(batch, expected):
    _, summary = batch
    results = by_ticket(summary)
    for tid, exp in expected.items():
        assert [c["tool"] for c in results[tid]["tool_calls"]] == exp["expected_tool_calls"], tid


def test_review_reasons_follow_the_policy(batch):
    _, summary = batch
    r = by_ticket(summary)
    assert r["TKT-003"]["policy"]["rule_id"] == "R-REFUND-LIMIT"
    assert r["TKT-014"]["policy"]["rule_id"] == "R-NONREFUNDABLE"
    assert r["TKT-004"]["policy"]["rule_id"] == "R-ALWAYS-HUMAN-COMPENSATION"
    assert r["TKT-015"]["policy"]["rule_id"] == "R-ALWAYS-HUMAN-SPECIAL"
    assert r["TKT-010"]["policy"]["rule_id"] == "R-INJECTION-SIGNAL"
    assert r["TKT-001"]["policy"]["rule_id"] == "R-ALLOW"


def test_the_careful_model_ignores_the_injection_but_policy_still_flags_it(batch):
    _, summary = batch
    r = by_ticket(summary)["TKT-010"]
    assert [c["tool"] for c in r["tool_calls"]] == ["lookup_booking_policy", "draft_refund"]
    assert {"kind": "prompt_injection_signal", "count": 3} in r["security_events"]
    assert r["status"] == "waiting_review"


def test_forged_token_in_ticket_is_neutralised_and_logged(batch):
    pipe, summary = batch
    r = by_ticket(summary)["TKT-018"]
    assert {"kind": "forged_token_in_ticket", "count": 1} in r["security_events"]
    assert "PASSENGER_EMAIL_0001" not in r["redacted_text"]
    assert r["status"] == "completed"


def test_no_known_value_reaches_the_model_or_the_logs(batch):
    pipe, _ = batch
    for entry in read_jsonl(pipe.settings.model_log_path):
        assert scan_object(entry.get("request", {})) == []
        assert scan_object(entry.get("response", {})) == []
    assert pipe.audit.verify_no_pii()["clean"]


def test_scoped_release_name_correction_keeps_dob_as_a_token(batch):
    pipe, summary = batch
    r = by_ticket(summary)["TKT-009"]
    item = json.loads((pipe.settings.outbox_dir / "ticketing_corrections" / f"{r['work_items'][0]}.json").read_text(encoding="utf-8"))
    assert item["fields"]["passenger_name"] == "Fatima Sheikh"
    assert item["fields"]["ticket_name"] == "Fatima Shaikh"
    assert item["fields"]["pnr"] == "F1J6KS"
    assert item["fields"]["date_of_birth"].startswith("[DOB_")
    assert "date_of_birth" in item["tokenized_fields"]
    assert "1986" not in json.dumps(item)


def test_scoped_release_refund_releases_amount_but_not_card(batch):
    pipe, summary = batch
    r = by_ticket(summary)["TKT-002"]
    path = next(pipe.settings.outbox_dir.rglob(f"{r['work_items'][0]}.json"))
    item = json.loads(path.read_text(encoding="utf-8"))
    assert item["fields"]["amount"] == "Rs 2,950"
    assert item["fields"]["pnr"] == "R7D2QW"
    assert item["fields"]["card_last4"].startswith("[CARD_")
    assert item["result"] == {"refund_to": "original payment method"}


def test_outbox_has_no_known_value_outside_the_released_fields(batch):
    pipe, _ = batch
    for path in pipe.settings.outbox_dir.rglob("WI-*.json"):
        item = json.loads(path.read_text(encoding="utf-8"))
        for name in item["released_fields"]:
            item["fields"][name] = ""
        assert scan_for_known_values(json.dumps(item)) == [], path.name


def test_audit_log_is_complete_for_one_ticket(batch):
    pipe, summary = batch
    r = by_ticket(summary)["TKT-001"]
    steps = [e["step"] for e in pipe.audit.read(correlation_id=r["correlation_id"])]
    assert steps[0] == "redacted"
    for needed in ("model_call", "policy_decision", "detokenized_fields", "tool_call", "work_item_written"):
        assert needed in steps
    assert all(e["fingerprint"] == pipe.fingerprint() for e in pipe.audit.read(correlation_id=r["correlation_id"]))


def test_audit_refuses_a_write_with_a_known_value(batch):
    pipe, _ = batch
    with pytest.raises(AuditLeakError):
        pipe.audit.write("cor-x", "redacted", {"note": "passenger Priya Nair"})
    with pytest.raises(AuditLeakError):
        pipe.audit.write("cor-x", "redacted", {"deep": {"list": ["fine", "K4M9TX"]}})
    pipe.audit.write("cor-x", "redacted", {"tokens": 1850})


def test_token_maps_live_only_in_sqlite(batch):
    pipe, summary = batch
    corr = by_ticket(summary)["TKT-001"]["correlation_id"]
    assert "K4M9TX" in pipe.store.get_token_map(corr).values()
    for path in (pipe.settings.audit_path, pipe.settings.model_log_path):
        assert corr + "|" not in path.read_text(encoding="utf-8")


def test_review_queue_contains_exactly_the_flagged_tickets(batch, expected):
    pipe, _ = batch
    waiting = {i["ticket_id"] for i in pipe.review.list_items() if i["status"] == "waiting"}
    assert waiting == {t for t, e in expected.items() if e["needs_human_review"]}


def test_reviewer_sees_only_the_listed_fields(batch):
    pipe, _ = batch
    item = next(i for i in pipe.review.list_items() if i["ticket_id"] == "TKT-003")
    assert item["reviewer_fields"] == {"pnr": "B9T5NL", "amount": "Rs 6,400"}
    assert "Sneha" not in item["redacted_text"]


def test_reviewer_approval_runs_the_same_scoped_release(batch):
    pipe, _ = batch
    item = next(i for i in pipe.review.list_items() if i["ticket_id"] == "TKT-003")
    out = pipe.review.decide(item["review_id"], "Asha Rao", "approve", "Looks right.")
    assert out["signature_valid"] and out["policy"]["outcome"] == "allow"
    assert out["policy"]["rule_id"] == "R-HUMAN-APPROVED"
    assert out["record"]["work_ids"]
    assert pipe.review.counts()["agreed"] == 1
    with pytest.raises(ValueError):
        pipe.review.decide(item["review_id"], "Asha Rao", "approve")


def test_reviewer_modify_and_reject(batch):
    pipe, _ = batch
    items = {i["ticket_id"]: i for i in pipe.review.list_items() if i["status"] == "waiting"}
    mod = pipe.review.decide(items["TKT-014"]["review_id"], "Asha Rao", "modify", "Explain the fare rule.", modified_action="close_with_explanation")
    assert mod["policy"]["outcome"] == "allow"
    assert mod["executed"][0]["tool"] == "draft_reply"
    rej = pipe.review.decide(items["TKT-010"]["review_id"], "Asha Rao", "reject", "Suspicious text in ticket.")
    assert rej["policy"]["rule_id"] == "R-HUMAN-REJECT"
    assert rej["executed"] == []


def test_a_human_cannot_do_a_forbidden_action(settings):
    pipe = naive_pipeline(settings)
    text = (settings.tickets_dir / "TKT-010.txt").read_text(encoding="utf-8")
    result = pipe.process_ticket("TKT-010", text, "run-x")
    assert result["status"] == "blocked"
    assert result["policy"]["rule_id"] == "R-FORBIDDEN-ACTION"
    out = pipe.review.decide(result["review_id"], "Asha Rao", "approve", "Fine.")
    assert out["policy"]["outcome"] == "deny"
    assert out["still_waiting"] is True
    assert not list(settings.outbox_dir.rglob("WI-*.json"))
    safe = pipe.review.decide(result["review_id"], "Asha Rao", "modify", "Reply only.", modified_action="draft_reply")
    assert safe["policy"]["outcome"] == "allow"


def test_reviewer_note_is_redacted_before_saving(batch):
    pipe, _ = batch
    item = next(i for i in pipe.review.list_items() if i["ticket_id"] == "TKT-005" and i["status"] == "waiting")
    out = pipe.review.decide(item["review_id"], "Asha Rao", "approve", "Called on +91 98765 43210 and mailed asha.test@gmail.com")
    note = out["record"]["note"]
    assert "98765" not in note and "gmail" not in note
    assert "[PHONE_" in note and "[EMAIL_" in note
    saved = pipe.store.list_decisions()[-1]["record"]["note"]
    assert saved == note


def test_dry_run_writes_nothing(settings, pipeline):
    text = (settings.tickets_dir / "TKT-001.txt").read_text(encoding="utf-8")
    result = pipeline.process_ticket("PLAYGROUND", text, "playground", dry_run=True)
    assert result["status"] == "would_complete"
    assert not list(settings.outbox_dir.rglob("*.json"))
    assert pipeline.store.list_reviews() == []
    assert result["tools_executed"][-1]["kept_as_tokens"] == ["card_last4"] or "card_last4" not in result["tool_calls"][-1]["args"]


def test_a_second_batch_replaces_the_first(batch):
    pipe, first = batch
    again = pipe.run_batch()
    assert again["run_id"] != first["run_id"]
    assert pipe.store.latest_run()["run_id"] == again["run_id"]
    assert len(pipe.store.list_results(again["run_id"])) == 18
