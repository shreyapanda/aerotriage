from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class Signer:
    def __init__(self, secret: str):
        self._key = secret.encode("utf-8")

    def signature(self, item: dict) -> str:
        body = {k: v for k, v in item.items() if k != "signature"}
        return hmac.new(self._key, canonical(body), hashlib.sha256).hexdigest()

    def sign(self, item: dict) -> dict:
        signed = dict(item)
        signed["signature"] = self.signature(item)
        return signed

    def verify(self, item: dict) -> bool:
        sig = item.get("signature")
        return isinstance(sig, str) and hmac.compare_digest(sig, self.signature(item))


def write_signed(path: Path, signer: Signer, item: dict) -> dict:
    signed = signer.sign(item)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(signed, indent=2, ensure_ascii=False), encoding="utf-8")
    return signed


def verify_file(path: Path, signer: Signer, base: Path | None = None) -> dict:
    shown = str(path.relative_to(base)) if base else str(path)
    try:
        item = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"path": shown, "id": None, "kind": "unknown", "valid": False, "error": "unreadable or not JSON"}
    kind = "decision" if "decision_id" in item else "work_item"
    ident = item.get("decision_id") or item.get("work_id")
    valid = isinstance(item, dict) and signer.verify(item)
    return {"path": shown, "id": ident, "kind": kind, "valid": valid, "error": None if valid else "signature does not match"}


def verify_outbox(outbox_dir: Path, signer: Signer) -> list[dict]:
    if not outbox_dir.exists():
        return []
    return [verify_file(p, signer, outbox_dir) for p in sorted(outbox_dir.rglob("*.json"))]
