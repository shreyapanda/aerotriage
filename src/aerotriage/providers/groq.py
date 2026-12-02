from __future__ import annotations

import httpx

from . import ProviderError, ProviderReply, TransientProviderError, retry_after_seconds


class GroqProvider:
    """Groq free tier through its OpenAI-compatible chat completions endpoint."""

    name = "groq"

    def __init__(self, api_key: str, model: str, client: httpx.Client | None = None, base_url: str = "https://api.groq.com/openai/v1"):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(timeout=60.0)

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderReply:
        if not self.api_key:
            raise ProviderError("GROQ_API_KEY is not set")
        body = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            resp = self.client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json=body,
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise TransientProviderError(f"groq request failed: {type(exc).__name__}") from exc
        if resp.status_code == 429:
            raise TransientProviderError("groq returned 429", rate_limited=True, retry_after=retry_after_seconds(resp))
        if resp.status_code >= 500:
            raise TransientProviderError(f"groq returned {resp.status_code}")
        if resp.status_code >= 400:
            raise ProviderError(f"groq returned {resp.status_code}")
        try:
            data = resp.json()
            text = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError("groq response had an unexpected shape") from exc
        usage = data.get("usage") or {}
        return ProviderReply(text or "", usage.get("prompt_tokens"), usage.get("completion_tokens"))
