from dataclasses import dataclass


class ProviderError(Exception):
    """A failure that retrying will not fix, such as a rejected API key."""


class TransientProviderError(ProviderError):
    """A failure worth retrying: timeout, rate limit or a 5xx response. A rate limit carries
    the number of seconds the provider asked us to wait, when it said."""

    def __init__(self, message: str, rate_limited: bool = False, retry_after: float | None = None):
        super().__init__(message)
        self.rate_limited = rate_limited
        self.retry_after = retry_after


def retry_after_seconds(response) -> float | None:
    headers = getattr(response, "headers", None) or {}
    raw = headers.get("retry-after") if hasattr(headers, "get") else None
    try:
        return max(0.0, float(str(raw).strip().rstrip("s"))) if raw not in (None, "") else None
    except ValueError:
        return None


@dataclass
class ProviderReply:
    text: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
