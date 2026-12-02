from __future__ import annotations

import hashlib

from .config import Settings

PROMPT_VERSION = "triage-prompt-v1"

_cache: dict[tuple, str] = {}


def compute(settings: Settings) -> str:
    """sha256 over policy.yaml, sops.yaml and the prompt version. Any edit to a rule, an SOP
    or the prompt changes it, which the dashboard shows as drift."""
    paths = [settings.policy_dir / "policy.yaml", settings.policy_dir / "sops.yaml"]
    stamp = tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in paths) + (PROMPT_VERSION,)
    cached = _cache.get(stamp)
    if cached:
        return cached
    h = hashlib.sha256()
    for p in paths:
        h.update(p.read_bytes())
        h.update(b"\0")
    h.update(PROMPT_VERSION.encode())
    value = h.hexdigest()
    _cache.clear()
    _cache[stamp] = value
    return value


def short(fingerprint: str) -> str:
    return fingerprint[:12]
