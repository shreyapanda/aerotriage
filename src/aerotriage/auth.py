from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass

from .audit import append_jsonl, utc_now
from .config import Settings

ISSUER = "aerotriage"
PBKDF2_ROUNDS = 200_000
MAX_FAILURES = 5
LOCK_SECONDS = 300
HEADER = {"alg": "HS256", "typ": "JWT"}


class AuthError(Exception):
    """Wrong credentials or an unusable token."""


class LockedOut(AuthError):
    def __init__(self, retry_after: int):
        super().__init__("too many failed attempts")
        self.retry_after = retry_after


@dataclass(frozen=True)
class User:
    username: str
    role: str


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _json(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def encode_token(payload: dict, key: bytes) -> str:
    """A standard HS256 JSON Web Token: header.payload.signature, each part base64url."""
    signing_input = _b64(_json(HEADER)) + "." + _b64(_json(payload))
    signature = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64(signature)


def decode_token(token: str, key: bytes, now: float | None = None) -> dict:
    parts = (token or "").split(".")
    if len(parts) != 3:
        raise AuthError("malformed token")
    try:
        header = json.loads(_unb64(parts[0]))
        payload = json.loads(_unb64(parts[1]))
        given = _unb64(parts[2])
    except (ValueError, TypeError):
        raise AuthError("malformed token")
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise AuthError("unsupported algorithm")
    expected = hmac.new(key, (parts[0] + "." + parts[1]).encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(given, expected):
        raise AuthError("bad signature")
    if not isinstance(payload, dict) or payload.get("iss") != ISSUER:
        raise AuthError("wrong issuer")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or (now if now is not None else time.time()) >= exp:
        raise AuthError("token expired")
    return payload


class AuthService:
    """Two accounts from the settings, PBKDF2 password checks, a login lockout and signed tokens."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.enabled = settings.auth_enabled
        self.ttl = max(1, settings.token_ttl_minutes) * 60
        self.key = hmac.new(settings.signing_secret.encode("utf-8"), b"aerotriage-jwt-v1", hashlib.sha256).digest()
        self._salt = secrets.token_bytes(16)
        self._users: dict[str, tuple[str, bytes]] = {}
        for name, password, role in (
            (settings.owner_user, settings.owner_password, "owner"),
            (settings.guest_user, settings.guest_password, "guest"),
        ):
            if name and password:
                self._users[name.strip().lower()] = (role, self._hash(password))
        self._decoy = self._hash(secrets.token_urlsafe(16))
        self._failures: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def _hash(self, password: str) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), self._salt, PBKDF2_ROUNDS)

    def _log(self, event: str, username: str, ip: str) -> None:
        append_jsonl(self.settings.logs_dir / "auth.jsonl", {"timestamp": utc_now(), "event": event, "user": username[:60], "ip": ip})

    def _locked_for(self, key: tuple[str, str], now: float) -> int:
        recent = [t for t in self._failures.get(key, []) if now - t < LOCK_SECONDS]
        self._failures[key] = recent
        if len(recent) >= MAX_FAILURES:
            return int(LOCK_SECONDS - (now - recent[0])) + 1
        return 0

    def login(self, username: str, password: str, ip: str = "unknown") -> tuple[str, User, int]:
        name = (username or "").strip().lower()
        key = (name, ip)
        now = time.time()
        with self._lock:
            wait = self._locked_for(key, now)
        if wait:
            self._log("login_locked", name, ip)
            raise LockedOut(wait)
        record = self._users.get(name)
        candidate = self._hash(password or "")
        stored = record[1] if record else self._decoy
        if not (hmac.compare_digest(candidate, stored) and record):
            with self._lock:
                self._failures.setdefault(key, []).append(now)
            self._log("login_failed", name, ip)
            raise AuthError("Wrong username or password.")
        with self._lock:
            self._failures.pop(key, None)
        user = User(name, record[0])
        exp = int(now) + self.ttl
        token = encode_token({"iss": ISSUER, "sub": user.username, "role": user.role, "iat": int(now), "exp": exp}, self.key)
        self._log("login_ok", name, ip)
        return token, user, exp

    def verify(self, token: str) -> User:
        payload = decode_token(token, self.key)
        name = str(payload.get("sub", "")).lower()
        record = self._users.get(name)
        if record is None or record[0] != payload.get("role"):
            raise AuthError("unknown account")
        return User(name, record[0])

    def logout(self, username: str, ip: str = "unknown") -> None:
        self._log("logout", username, ip)
