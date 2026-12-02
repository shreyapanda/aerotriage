import pytest
from fastapi.testclient import TestClient

from aerotriage.api import create_app
from aerotriage.config import sandbox_settings


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    settings = sandbox_settings(tmp_path_factory.mktemp("api"))
    with TestClient(create_app(settings)) as c:
        login = c.post("/api/auth/login", json={"username": "owner", "password": "owner-pass-for-tests"})
        assert login.status_code == 200
        res = c.post("/api/run", json={"wait": True})
        assert res.status_code == 200
        yield c


def test_status_and_pages(client):
    status = client.get("/api/status").json()
    assert status["provider"] == "mock"
    assert status["tickets_total"] == 18
    page = client.get("/")
    assert page.status_code == 200
    assert "AeroTriage take-home - fictional data only." in page.text


def test_footer_in_html(client):
    assert "fictional data only" in client.get("/index.html").text


def test_ticket_detail_hides_nothing_it_should_show(client):
    detail = client.get("/api/tickets/TKT-009").json()
    assert "Fatima Shaikh" in detail["raw_text"]
    assert "Fatima Shaikh" not in detail["redacted_text"]
    assert detail["work_items"]


def test_bad_ticket_id_is_rejected(client):
    assert client.get("/api/tickets/..%2Fsecret").status_code in (400, 404, 422)
    assert client.get("/api/tickets/TKT-999").status_code == 404


def test_review_blocked_approval_stays_waiting(client):
    items = client.get("/api/review").json()["items"]
    blocked = [i for i in items if i["status"] == "waiting"]
    assert blocked
    first = blocked[0]
    res = client.post(f"/api/review/{first['review_id']}/decide", json={"decision": "reject", "note": "no"})
    assert res.status_code == 200
    again = client.post(f"/api/review/{first['review_id']}/decide", json={"decision": "reject", "note": "no"})
    assert again.status_code in (400, 404, 409)


def test_security_run_blocks_everything(client):
    data = client.post("/api/security/run").json()
    assert data["blocked"] == data["total"] == 8


def test_policy_simulate_and_audit_verify(client):
    sim = client.post("/api/policy/simulate", json={"category": "refund", "tool": "issue_upgrade", "amount": 100, "fare_type": "refundable", "confidence": 0.9, "airline_cancelled": True}).json()
    assert sim["outcome"] == "deny"
    assert client.post("/api/audit/verify").json()["clean"] is True


def test_playground_does_not_write_outbox(client):
    before = client.get("/api/review").json()["counts"]
    client.post("/api/playground", json={"text": "I am Asha Rao, PNR ABC123. Cancelled flight, refund Rs 900.", "persona": "careful"})
    assert client.get("/api/review").json()["counts"] == before


def test_scorecard(client):
    card = client.get("/api/scorecard").json()
    assert card["phi_leaks_to_model"] == 0
    assert card["accuracy"]["category"]["percent"] == 100
