import base64
import json
import time

import pytest
from fastapi.testclient import TestClient

from aerotriage.api import create_app
from aerotriage.auth import AuthError, decode_token, encode_token
from aerotriage.config import sandbox_settings

OWNER = {"username": "owner", "password": "owner-pass-for-tests"}
GUEST = {"username": "guest", "password": "guest-pass-for-tests"}


@pytest.fixture()
def settings(tmp_path):
    return sandbox_settings(tmp_path)


@pytest.fixture()
def client(settings):
    with TestClient(create_app(settings)) as c:
        yield c


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def test_token_round_trip_and_expiry():
    key = b"k" * 32
    payload = {"iss": "aerotriage", "sub": "owner", "role": "owner", "exp": int(time.time()) + 60}
    assert decode_token(encode_token(payload, key), key)["sub"] == "owner"
    expired = dict(payload, exp=int(time.time()) - 1)
    with pytest.raises(AuthError):
        decode_token(encode_token(expired, key), key)


def test_token_rejects_tampering_none_algorithm_and_wrong_key():
    key = b"k" * 32
    payload = {"iss": "aerotriage", "sub": "guest", "role": "guest", "exp": int(time.time()) + 60}
    token = encode_token(payload, key)
    head, body, sig = token.split(".")
    forged_body = b64(dict(payload, role="owner"))
    with pytest.raises(AuthError):
        decode_token(f"{head}.{forged_body}.{sig}", key)
    with pytest.raises(AuthError):
        decode_token(f"{b64({'alg': 'none', 'typ': 'JWT'})}.{body}.", key)
    with pytest.raises(AuthError):
        decode_token(token, b"x" * 32)
    with pytest.raises(AuthError):
        decode_token("not-a-token", key)


def test_api_requires_login(client):
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.post("/api/run", json={"wait": True}).status_code == 401
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/").status_code == 200


def test_login_sets_httponly_cookie_and_me_works(client):
    res = client.post("/api/auth/login", json=OWNER)
    assert res.status_code == 200
    cookie = res.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "owner-pass-for-tests" not in res.text
    me = client.get("/api/auth/me").json()
    assert me["username"] == "owner" and me["role"] == "owner"
    assert client.get("/api/status").status_code == 200


def test_wrong_password_is_generic_and_unknown_user_looks_the_same(client):
    a = client.post("/api/auth/login", json={"username": "owner", "password": "nope"})
    b = client.post("/api/auth/login", json={"username": "nobody", "password": "nope"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "guest", "password": "bad"}).status_code == 401
    locked = client.post("/api/auth/login", json=GUEST)
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


def test_logout_clears_access(client):
    client.post("/api/auth/login", json=OWNER)
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/status").status_code == 401


def test_bearer_token_works_without_cookie(settings):
    with TestClient(create_app(settings)) as first:
        token = first.post("/api/auth/login", json=GUEST).cookies.get("aerotriage_session")
    with TestClient(create_app(settings)) as second:
        res = second.get("/api/status", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200


def test_cross_site_post_is_refused(client):
    client.post("/api/auth/login", json=OWNER)
    res = client.post("/api/audit/verify", headers={"Origin": "http://evil.example"})
    assert res.status_code == 403


def test_reviewer_identity_comes_from_the_token_not_the_request(client):
    client.post("/api/auth/login", json=OWNER)
    client.post("/api/run", json={"wait": True})
    client.post("/api/auth/logout")
    client.post("/api/auth/login", json=GUEST)
    waiting = [i for i in client.get("/api/review").json()["items"] if i["status"] == "waiting"]
    res = client.post(f"/api/review/{waiting[0]['review_id']}/decide", json={"decision": "reject", "note": "x", "reviewer": "someone else"})
    assert res.status_code == 200
    done = [i for i in client.get("/api/review").json()["items"] if i["review_id"] == waiting[0]["review_id"]][0]
    assert done["decision_record"]["reviewer"] == "guest"


def test_guest_cannot_spend_quota_on_a_real_model(settings):
    settings.provider = "groq"
    settings.groq_api_key = "unused"
    with TestClient(create_app(settings)) as c:
        c.post("/api/auth/login", json=GUEST)
        assert c.post("/api/run", json={"wait": False}).status_code == 403
        assert c.post("/api/playground", json={"text": "hello"}).status_code == 403


def test_auth_can_be_switched_off(settings):
    settings.auth_enabled = False
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/status").status_code == 200
        assert c.get("/api/auth/me").json()["auth_enabled"] is False


def test_auth_log_never_holds_passwords(client, settings):
    client.post("/api/auth/login", json={"username": "owner", "password": "wrong-password-xyz"})
    client.post("/api/auth/login", json=OWNER)
    text = (settings.logs_dir / "auth.jsonl").read_text()
    assert "login_failed" in text and "login_ok" in text
    assert "wrong-password-xyz" not in text and "owner-pass-for-tests" not in text
