from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass

from .audit import AuditLog, append_jsonl, utc_now
from .config import Settings
from .providers import ProviderError, TransientProviderError
from .redactor import scan_for_known_values


class GatewayError(Exception):
    pass


class BudgetExceeded(GatewayError):
    def __init__(self, budget: str, detail: str):
        super().__init__(f"{budget} budget exceeded: {detail}")
        self.budget = budget


class LeakRefused(GatewayError):
    pass


class ModelUnavailable(GatewayError):
    pass


@dataclass
class ModelReply:
    text: str
    prompt_tokens: int
    completion_tokens: int
    estimated: bool
    provider: str
    model: str


def estimate_tokens(text: str) -> int:
    return max(1, math.ceil(len(text) / 4))


def build_provider(settings: Settings, persona: str | None = None):
    from .providers.gemini import GeminiProvider
    from .providers.groq import GroqProvider
    from .providers.mock import MockProvider
    from .providers.ollama import OllamaProvider

    name = settings.provider
    if name == "groq":
        return GroqProvider(settings.groq_api_key, settings.model)
    if name == "gemini":
        return GeminiProvider(settings.gemini_api_key, settings.model)
    if name == "ollama":
        return OllamaProvider(settings.ollama_host, settings.model)
    if name == "mock":
        return MockProvider(settings.model, persona or settings.persona)
    raise ValueError(f"unknown MODEL_PROVIDER {name!r}; use mock, groq, gemini or ollama")


class Gateway:
    """The only place a model is called. It scans the outgoing request for known sensitive
    values, enforces budgets, retries once on a transient error and logs every exchange."""

    def __init__(self, settings: Settings, provider=None, audit: AuditLog | None = None, persona: str | None = None):
        self.settings = settings
        self.provider = provider or build_provider(settings, persona)
        self.audit = audit or AuditLog(settings)
        self._lock = threading.Lock()
        self._pace_lock = threading.Lock()
        self._last_call = 0.0
        self.start_batch()

    @property
    def provider_name(self) -> str:
        return getattr(self.provider, "name", self.settings.provider)

    @property
    def model_name(self) -> str:
        return getattr(self.provider, "model", self.settings.model)

    @property
    def persona(self) -> str | None:
        return getattr(self.provider, "persona", None)

    def start_batch(self) -> None:
        with self._lock:
            self.calls = 0
            self.batch_tokens = 0
            self.ticket_tokens: dict[str, int] = {}

    def usage(self) -> dict:
        with self._lock:
            return {"calls": self.calls, "tokens": self.batch_tokens}

    def _log_request(self, entry: dict) -> None:
        append_jsonl(self.settings.model_log_path, entry)

    def _refuse(self, correlation_id: str, agent_name: str, reason: str, matches: list[dict] | None = None) -> None:
        by_type: dict[str, int] = {}
        for m in matches or []:
            by_type[m["type"]] = by_type.get(m["type"], 0) + 1
        self._log_request(
            {
                "timestamp": utc_now(),
                "correlation_id": correlation_id,
                "agent": agent_name,
                "provider": self.provider_name,
                "model": self.model_name,
                "status": "refused",
                "reason": reason,
                "matches_by_type": by_type,
            }
        )
        self.audit.write(correlation_id, "security_event", {"kind": reason, "matches_by_type": by_type})

    def _pace(self) -> None:
        """Keep a minimum gap between model calls so free-tier rate limits are not hit in the first place."""
        gap = self.settings.min_call_interval_seconds
        if gap <= 0:
            return
        with self._pace_lock:
            wait = self._last_call + gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.monotonic()

    def _check_budgets(self, correlation_id: str, estimated_prompt: int) -> None:
        s = self.settings
        with self._lock:
            problem = None
            if self.calls + 1 > s.max_calls_per_batch:
                problem = ("calls", f"limit {s.max_calls_per_batch} calls per batch")
            elif self.ticket_tokens.get(correlation_id, 0) + estimated_prompt > s.max_tokens_per_ticket:
                problem = ("ticket_tokens", f"limit {s.max_tokens_per_ticket} tokens per ticket")
            elif self.batch_tokens + estimated_prompt > s.max_tokens_per_batch:
                problem = ("batch_tokens", f"limit {s.max_tokens_per_batch} tokens per batch")
        if problem:
            self._log_request(
                {
                    "timestamp": utc_now(),
                    "correlation_id": correlation_id,
                    "status": "budget_exceeded",
                    "budget": problem[0],
                }
            )
            self.audit.write(correlation_id, "model_call", {"status": "budget_exceeded", "budget": problem[0]})
            raise BudgetExceeded(*problem)

    def complete(self, correlation_id: str, agent_name: str, system_prompt: str, user_prompt: str) -> ModelReply:
        outgoing = scan_for_known_values(system_prompt + "\n" + user_prompt)
        if outgoing:
            self._refuse(correlation_id, agent_name, "outgoing_request_contains_known_value", outgoing)
            raise LeakRefused("outgoing request contains a known sensitive value and was not sent")

        estimated_prompt = estimate_tokens(system_prompt) + estimate_tokens(user_prompt)
        last_error = "unknown"
        attempt = 0
        other_retries = 1
        rate_retries = self.settings.rate_limit_retries
        while True:
            attempt += 1
            self._check_budgets(correlation_id, estimated_prompt)
            self._pace()
            with self._lock:
                self.calls += 1
            try:
                reply = self.provider.generate(system_prompt, user_prompt)
            except TransientProviderError as exc:
                last_error = str(exc)
                limited = getattr(exc, "rate_limited", False)
                self.audit.write(correlation_id, "model_call", {"status": "rate_limited" if limited else "transient_error", "attempt": attempt, "error": last_error})
                if limited:
                    with self._lock:
                        self.calls -= 1
                    if rate_retries <= 0:
                        break
                    rate_retries -= 1
                    asked = getattr(exc, "retry_after", None)
                    wait = asked if asked is not None else self.settings.rate_limit_wait_seconds
                    wait = min(max(wait, self.settings.retry_delay_seconds), self.settings.max_wait_seconds)
                else:
                    if other_retries <= 0:
                        break
                    other_retries -= 1
                    wait = self.settings.retry_delay_seconds
                if wait:
                    time.sleep(wait)
                continue
            except ProviderError as exc:
                self.audit.write(correlation_id, "model_call", {"status": "provider_error", "attempt": attempt, "error": str(exc)})
                raise ModelUnavailable(f"model unavailable: {exc}") from exc

            estimated = reply.prompt_tokens is None or reply.completion_tokens is None
            prompt_tokens = reply.prompt_tokens if reply.prompt_tokens is not None else estimate_tokens(system_prompt + user_prompt)
            completion_tokens = reply.completion_tokens if reply.completion_tokens is not None else estimate_tokens(reply.text)

            leaked = scan_for_known_values(reply.text)
            if leaked:
                self._refuse(correlation_id, agent_name, "model_response_contains_known_value", leaked)
                raise LeakRefused("model response contains a known sensitive value and was discarded")

            with self._lock:
                total = prompt_tokens + completion_tokens
                self.batch_tokens += total
                self.ticket_tokens[correlation_id] = self.ticket_tokens.get(correlation_id, 0) + total
            self._log_request(
                {
                    "timestamp": utc_now(),
                    "correlation_id": correlation_id,
                    "agent": agent_name,
                    "provider": self.provider_name,
                    "model": self.model_name,
                    "status": "ok",
                    "attempt": attempt,
                    "request": {"system": system_prompt, "user": user_prompt},
                    "response": {"text": reply.text},
                    "tokens": {
                        "prompt": prompt_tokens,
                        "completion": completion_tokens,
                        "total": prompt_tokens + completion_tokens,
                        "estimated": estimated,
                    },
                }
            )
            self.audit.write(
                correlation_id,
                "model_call",
                {
                    "agent": agent_name,
                    "provider": self.provider_name,
                    "model": self.model_name,
                    "attempt": attempt,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "estimated": estimated,
                },
            )
            return ModelReply(reply.text, prompt_tokens, completion_tokens, estimated, self.provider_name, self.model_name)

        raise ModelUnavailable(f"model unavailable: {last_error}")
