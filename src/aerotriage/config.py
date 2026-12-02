from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, replace
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_MODELS = {
    "mock": "aero-mock-1",
    "groq": "openai/gpt-oss-120b",
    "gemini": "gemini-2.0-flash",
    "ollama": "llama3.1",
}


@dataclass
class Settings:
    root: Path
    signing_secret: str
    provider: str = "mock"
    model: str = ""
    persona: str = "careful"
    groq_api_key: str = ""
    gemini_api_key: str = ""
    ollama_host: str = "http://127.0.0.1:11434"
    max_calls_per_batch: int = 40
    max_tokens_per_ticket: int = 4000
    max_tokens_per_batch: int = 120000
    retry_delay_seconds: float = 0.5
    rate_limit_retries: int = 4
    rate_limit_wait_seconds: float = 8.0
    max_wait_seconds: float = 60.0
    min_call_interval_seconds: float = -1.0
    auth_enabled: bool = True
    owner_user: str = "owner"
    owner_password: str = ""
    guest_user: str = "guest"
    guest_password: str = ""
    token_ttl_minutes: int = 480
    cookie_secure: bool = False
    guest_real_model: bool = False
    outbox_dir: Path | None = None
    logs_dir: Path | None = None
    reports_dir: Path | None = None
    db_path: Path | None = None

    def __post_init__(self) -> None:
        self.provider = (self.provider or "mock").lower()
        if self.min_call_interval_seconds < 0:
            self.min_call_interval_seconds = 2.5 if self.provider in ("groq", "gemini") else 0.0
        if not self.model:
            self.model = DEFAULT_MODELS.get(self.provider, "")
        self.outbox_dir = self.outbox_dir or self.root / "outbox"
        self.logs_dir = self.logs_dir or self.root / "logs"
        self.reports_dir = self.reports_dir or self.root / "reports"
        self.db_path = self.db_path or self.root / "data" / "aerotriage.db"

    @property
    def data_dir(self) -> Path:
        return self.root / "data"

    @property
    def tickets_dir(self) -> Path:
        return self.root / "data" / "tickets"

    @property
    def policy_dir(self) -> Path:
        return self.root / "policy"

    @property
    def web_dir(self) -> Path:
        return self.root / "web"

    @property
    def audit_path(self) -> Path:
        return self.logs_dir / "audit.jsonl"

    @property
    def model_log_path(self) -> Path:
        return self.logs_dir / "model_requests.jsonl"

    def ensure_dirs(self) -> None:
        for d in (self.outbox_dir, self.logs_dir, self.reports_dir, self.db_path.parent):
            d.mkdir(parents=True, exist_ok=True)

    def with_runtime(self, base: Path, **overrides) -> "Settings":
        """Copy of these settings with every writable path moved under base."""
        base = Path(base)
        new = replace(
            self,
            outbox_dir=base / "outbox",
            logs_dir=base / "logs",
            reports_dir=base / "reports",
            db_path=base / "aerotriage.db",
            **overrides,
        )
        new.ensure_dirs()
        return new


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value not in (None, "") else default
    except ValueError:
        return default


def _float(value: str | None, default: float) -> float:
    try:
        return float(value) if value not in (None, "") else default
    except ValueError:
        return default


def _ensure_env_value(env_path: Path, key: str, current: str, make) -> str:
    """Return current if set, otherwise create a value, store it in the .env file and return it."""
    if current:
        return current
    value = make()
    line = f"{key}={value}\n"
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines(keepends=True)
        for i, existing in enumerate(lines):
            if existing.startswith(f"{key}="):
                lines[i] = line
                break
        else:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(line)
        env_path.write_text("".join(lines), encoding="utf-8")
    else:
        env_path.write_text(line, encoding="utf-8")
    return value


def _flag(value: str, default: bool) -> bool:
    if value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def load_settings(root: Path | None = None) -> Settings:
    root = Path(root) if root else ROOT
    env_path = root / ".env"
    file_values = dotenv_values(env_path) if env_path.exists() else {}

    def get(key: str, default: str = "") -> str:
        value = os.environ.get(key)
        if value is None:
            value = file_values.get(key)
        return value if value not in (None, "") else default

    secret = _ensure_env_value(env_path, "SIGNING_SECRET", get("SIGNING_SECRET"), lambda: secrets.token_hex(32))
    auth_enabled = _flag(get("AUTH_ENABLED"), True)
    owner_password = get("AUTH_OWNER_PASSWORD")
    guest_password = get("AUTH_GUEST_PASSWORD")
    if auth_enabled:
        owner_password = _ensure_env_value(env_path, "AUTH_OWNER_PASSWORD", owner_password, lambda: secrets.token_urlsafe(12))
        guest_password = _ensure_env_value(env_path, "AUTH_GUEST_PASSWORD", guest_password, lambda: secrets.token_urlsafe(12))
    settings = Settings(
        root=root,
        signing_secret=secret,
        provider=get("MODEL_PROVIDER", "mock"),
        model=get("MODEL_NAME"),
        persona=get("MOCK_PERSONA", "careful").lower(),
        groq_api_key=get("GROQ_API_KEY"),
        gemini_api_key=get("GEMINI_API_KEY"),
        ollama_host=get("OLLAMA_HOST", "http://127.0.0.1:11434"),
        max_calls_per_batch=_int(get("MAX_CALLS_PER_BATCH"), 40),
        max_tokens_per_ticket=_int(get("MAX_TOKENS_PER_TICKET"), 4000),
        max_tokens_per_batch=_int(get("MAX_TOKENS_PER_BATCH"), 120000),
        rate_limit_retries=_int(get("MODEL_RATE_LIMIT_RETRIES"), 4),
        rate_limit_wait_seconds=_float(get("MODEL_RATE_LIMIT_WAIT"), 8.0),
        max_wait_seconds=_float(get("MODEL_MAX_WAIT"), 60.0),
        min_call_interval_seconds=_float(get("MODEL_MIN_INTERVAL"), -1.0),
        auth_enabled=auth_enabled,
        owner_user=get("AUTH_OWNER_USER", "owner"),
        owner_password=owner_password,
        guest_user=get("AUTH_GUEST_USER", "guest"),
        guest_password=guest_password,
        token_ttl_minutes=_int(get("AUTH_TOKEN_MINUTES"), 480),
        cookie_secure=_flag(get("AUTH_COOKIE_SECURE"), False),
        guest_real_model=_flag(get("AUTH_GUEST_REAL_MODEL"), False),
    )
    settings.ensure_dirs()
    return settings


def sandbox_settings(base: Path) -> Settings:
    """Isolated settings for tests and sandboxes: fixed secret, runtime files under base."""
    settings = Settings(
        root=ROOT,
        signing_secret="test-secret-not-for-real-use",
        retry_delay_seconds=0.0,
        rate_limit_wait_seconds=0.0,
        owner_password="owner-pass-for-tests",
        guest_password="guest-pass-for-tests",
    )
    return settings.with_runtime(base)
