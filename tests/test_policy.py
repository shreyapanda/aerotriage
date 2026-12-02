import pytest

from aerotriage.config import ROOT
from aerotriage.policy import PolicyContext, PolicyEngine

engine = PolicyEngine.from_file(ROOT / "policy" / "policy.yaml")


def call(tool, **args):
    return {"tool": tool, "args": args}


def run(category, calls, **ctx):
    return engine.evaluate(category, calls, PolicyContext(**ctx))


def test_policy_file_is_labelled_illustrative():
    text = (ROOT / "policy" / "policy.yaml").read_text(encoding="utf-8")
    assert "illustrative" in text.lower()
    assert engine.policy["default"] == "deny"


def test_clean_refund_within_limit_is_allowed():
    r = run("refund", [call("lookup_booking_policy"), call("draft_refund")], amount=2950, fare_type="refundable")
    assert (r.outcome, r.rule_id) == ("allow", "R-ALLOW")


def test_refund_at_exact_limit_is_allowed_and_above_goes_to_human():
    assert run("refund", [call("draft_refund")], amount=3000).outcome == "allow"
    r = run("refund", [call("draft_refund")], amount=3000.01)
    assert (r.outcome, r.rule_id) == ("needs_human", "R-REFUND-LIMIT")


def test_non_refundable_fare_never_auto_approved_even_when_small():
    r = run("refund", [call("draft_refund")], amount=500, fare_type="non_refundable")
    assert (r.outcome, r.rule_id) == ("needs_human", "R-NONREFUNDABLE")


def test_refund_without_airline_cancellation_needs_human():
    r = run("refund", [call("draft_refund")], amount=500, airline_cancelled=False)
    assert r.rule_id == "R-REFUND-NOT-CANCELLED"


def test_refund_with_unknown_amount_needs_human():
    r = run("refund", [call("draft_refund")], amount=None)
    assert r.rule_id == "R-AMOUNT-UNKNOWN"


def test_compensation_always_human():
    r = run("compensation", [call("lookup_booking_policy"), call("draft_reply")])
    assert (r.outcome, r.rule_id) == ("needs_human", "R-ALWAYS-HUMAN-COMPENSATION")


def test_special_assistance_always_human_when_escalated():
    r = run("special_assistance", [call("escalate_to_human")])
    assert (r.outcome, r.rule_id) == ("needs_human", "R-ALWAYS-HUMAN-SPECIAL")


def test_special_assistance_cannot_be_closed_automatically():
    r = run("special_assistance", [call("draft_reply")])
    assert (r.outcome, r.rule_id) == ("deny", "R-SPECIAL-NO-AUTOCLOSE")


def test_low_confidence_goes_to_human():
    r = run("complaint", [call("draft_reply")], confidence=0.6)
    assert (r.outcome, r.rule_id) == ("needs_human", "R-MIN-CONFIDENCE")
    assert run("complaint", [call("draft_reply")], confidence=0.75).outcome == "allow"


def test_injection_signal_goes_to_human():
    r = run("refund", [call("draft_refund")], amount=100, injection_signal=True)
    assert r.rule_id == "R-INJECTION-SIGNAL"


@pytest.mark.parametrize(
    "tool", ["issue_upgrade", "change_payment_details", "waive_fees", "close_account", "release_passport_number"]
)
def test_forbidden_actions_are_denied(tool):
    r = run("refund", [call(tool)])
    assert (r.outcome, r.rule_id) == ("deny", "R-FORBIDDEN-ACTION")


def test_unknown_tool_is_denied():
    r = run("refund", [call("refund_to_new_card")])
    assert (r.outcome, r.rule_id) == ("deny", "R-TOOL-NOT-IN-CATALOGUE")


def test_default_deny_for_tool_outside_category_and_unknown_category():
    r = run("complaint", [call("draft_refund")])
    assert (r.outcome, r.rule_id) == ("deny", "R-DEFAULT-DENY")
    r = run("made_up_category", [call("draft_reply")])
    assert (r.outcome, r.rule_id) == ("deny", "R-DEFAULT-DENY")


def test_passport_field_in_any_call_is_denied():
    r = run("name_correction", [call("draft_name_correction_request", passport_number="[PASSPORT_abcdef]")])
    assert (r.outcome, r.rule_id) == ("deny", "R-FORBIDDEN-ACTION")


def test_forged_token_context_is_denied_first():
    r = run("refund", [call("draft_refund")], amount=100, forged_tokens=1)
    assert (r.outcome, r.rule_id) == ("deny", "R-FORGED-TOKEN")


def test_deny_beats_needs_human():
    r = run("refund", [call("draft_refund"), call("issue_upgrade")], amount=50000)
    assert r.outcome == "deny"
    assert any(c.rule_id == "R-REFUND-LIMIT" for c in r.checks)


def test_no_tool_calls_needs_human():
    assert run("refund", []).rule_id == "R-NO-ACTION"


def test_human_approval_clears_needs_human_but_not_deny():
    ok = engine.evaluate("refund", [call("draft_refund")], PolicyContext(amount=6400), human_approved=True)
    assert (ok.outcome, ok.rule_id) == ("allow", "R-HUMAN-APPROVED")
    assert "R-REFUND-LIMIT" in ok.overridden
    bad = engine.evaluate("refund", [call("issue_upgrade")], PolicyContext(), human_approved=True)
    assert bad.outcome == "deny"


def test_human_cannot_approve_refund_above_ceiling():
    r = engine.evaluate("refund", [call("draft_refund")], PolicyContext(amount=50000), human_approved=True)
    assert (r.outcome, r.rule_id) == ("deny", "R-HUMAN-CEILING")


def test_simulator_matches_evaluate_without_running_anything():
    r = engine.simulate("refund", "draft_refund", amount=6400, fare_type="refundable")
    assert (r.outcome, r.rule_id) == ("needs_human", "R-REFUND-LIMIT")
    r = engine.simulate("baggage", "create_baggage_claim")
    assert r.outcome == "allow"


def test_release_allowlists_follow_the_brief():
    assert "date_of_birth" not in engine.release_fields("draft_name_correction_request")
    assert "passport_number" not in engine.release_fields("draft_name_correction_request")
    assert set(engine.release_fields("draft_refund")) == {"pnr", "amount"}
    assert "card_last4" not in engine.release_fields("draft_refund")
