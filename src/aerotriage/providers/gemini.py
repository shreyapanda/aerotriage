from __future__ import annotations

import httpx

from . import ProviderError, ProviderReply, TransientProviderError, retry_after_seconds


class GeminiProvider:
    """Google AI Studio free tier (Gemini) through the generateContent endpoint."""

    name = "gemini"

    def __init__(self, api_key: str, model: str, client: httpx.Client | None = None, base_url: str = "https://generativelanguage.googleapis.com/v1beta"):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(timeout=60.0)

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderReply:
        if not self.api_key:
            raise ProviderError("GEMINI_API_KEY is not set")
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
        }
        try:
            resp = self.client.post(
                f"{self.base_url}/models/{self.model}:generateContent",
                headers={"x-goog-api-key": self.api_key},
                json=body,
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise TransientProviderError(f"gemini request failed: {type(exc).__name__}") from exc
        if resp.status_code == 429:
            raise TransientProviderError("gemini returned 429", rate_limited=True, retry_after=retry_after_seconds(resp))
        if resp.status_code >= 500:
            raise TransientProviderError(f"gemini returned {resp.status_code}")
        if resp.status_code >= 400:
            raise ProviderError(f"gemini returned {resp.status_code}")
        try:
            data = resp.json()
            text = "".join(part.get("text", "") for part in data["candidates"][0]["content"]["parts"])
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError("gemini response had an unexpected shape") from exc
        usage = data.get("usageMetadata") or {}
        return ProviderReply(text, usage.get("promptTokenCount"), usage.get("candidatesTokenCount"))
