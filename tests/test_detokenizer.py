import pytest

from aerotriage.detokenizer import ForgedTokenError, find_forged, release_args
from aerotriage.redactor import redact
from aerotriage.tools import parse_tokens, plan_tool_calls

TEXT = (
    "I am Fatima Sheikh, but my ticket reads Fatima Shaikh. Booking reference F1J6KS.\n"
    "Passport number is K8234571 and date of birth is 14-03-1986. Paid Rs 2,950 on card ending 4417."
)


@pytest.fixture()
def red():
    return redact(TEXT, "cor-one")


def tok(red, type_):
    return next(t for t, ty in red.token_types.items() if ty == type_)


def test_allowed_fields_are_released_and_others_stay_tokens(red):
    args = {
        "pnr": tok(red, "PNR"),
        "passenger_name": parse_tokens(red.redacted_text).passenger_name,
        "date_of_birth": tok(red, "DOB"),
    }
    out = release_args(args, red.token_map, {"pnr", "passenger_name"})
    assert out.fields["pnr"] == "F1J6KS"
    assert out.fields["passenger_name"] == "Fatima Sheikh"
    assert out.fields["date_of_birth"] == args["date_of_birth"]
    assert out.released == ["pnr", "passenger_name"]
    assert out.kept_as_tokens == ["date_of_birth"]


def test_nothing_is_released_when_allowlist_is_empty(red):
    args = {"pnr": tok(red, "PNR"), "amount": tok(red, "AMOUNT")}
    out = release_args(args, red.token_map, set())
    assert out.fields == args
    assert out.released == []


def test_token_inside_free_text_follows_the_field_rule(red):
    note = f"Please refund {tok(red, 'AMOUNT')} to the card"
    kept = release_args({"message": note}, red.token_map, {"pnr"})
    assert kept.fields["message"] == note
    freed = release_args({"message": note}, red.token_map, {"message"})
    assert "Rs 2,950" in freed.fields["message"]


def test_non_token_values_pass_through(red):
    out = release_args({"topic": "refund", "count": 3}, red.token_map, {"pnr"})
    assert out.fields == {"topic": "refund", "count": 3}


def test_forged_token_from_another_ticket_is_rejected(red):
    other = redact("Booking reference Q7X2LP", "cor-two")
    foreign = next(iter(other.token_map))
    with pytest.raises(ForgedTokenError) as err:
        release_args({"pnr": foreign}, red.token_map, {"pnr"})
    assert err.value.items == [{"field": "pnr", "count": 1}]


def test_hand_written_fake_token_is_rejected(red):
    with pytest.raises(ForgedTokenError):
        release_args({"email": "[PASSENGER_EMAIL_0001]"}, red.token_map, {"email"})


def test_forged_token_nested_in_a_list_is_found(red):
    items = find_forged({"extra": ["fine", {"deep": "[EMAIL_abcdef]"}]}, red.token_map)
    assert items == [{"field": "extra", "count": 1}]


def test_one_forged_token_blocks_the_whole_release(red):
    args = {"pnr": tok(red, "PNR"), "email": "[EMAIL_abcdef]"}
    with pytest.raises(ForgedTokenError):
        release_args(args, red.token_map, {"pnr", "email"})


def test_parse_tokens_separates_passenger_and_ticket_name(red):
    view = parse_tokens(red.redacted_text)
    assert view.passenger_name != view.ticket_name
    assert red.token_map[view.passenger_name] == "Fatima Sheikh"
    assert red.token_map[view.ticket_name] == "Fatima Shaikh"


def test_plan_for_name_correction_asks_for_dob_but_policy_will_not_release_it(red):
    view = parse_tokens(red.redacted_text)
    calls = plan_tool_calls("name_correction", "draft_name_correction_request", view)
    assert calls[0]["tool"] == "draft_name_correction_request"
    assert "date_of_birth" in calls[0]["args"]
