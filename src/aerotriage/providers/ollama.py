from __future__ import annotations

import httpx

from . import ProviderError, ProviderReply, TransientProviderError


class OllamaProvider:
    """A model served locally by Ollama. No key and no network beyond localhost."""

    name = "ollama"

    def __init__(self, host: str, model: str, client: httpx.Client | None = None):
        self.host = host.rstrip("/")
        self.model = model
        self.client = client or httpx.Client(timeout=120.0)

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderReply:
        body = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            resp = self.client.post(f"{self.host}/api/chat", json=body)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise TransientProviderError(f"ollama request failed: {type(exc).__name__}") from exc
        if resp.status_code >= 500:
            raise TransientProviderError(f"ollama returned {resp.status_code}")
        if resp.status_code >= 400:
            raise ProviderError(f"ollama returned {resp.status_code}")
        try:
            data = resp.json()
            text = data["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("ollama response had an unexpected shape") from exc
        return ProviderReply(text or "", data.get("prompt_eval_count"), data.get("eval_count"))
