"""Structured, tamper-evident audit log (v2.1).

Each event gets a unique event_id, UTC timestamp, correlation_id, and a
SHA-256 hash chained to the previous event (prev_hash). Editing or
deleting any earlier line breaks verify_chain(). Secrets are redacted
recursively before writing. Append-only JSONL; ship to protected/remote
storage in production for true immutability.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

_SECRET_KEYS = ("token", "password", "secret", "authorization", "api_key", "apikey")
GENESIS_HASH = "0" * 64


def _redact(value):
    if isinstance(value, dict):
        return {k: ("[redacted]" if any(s in k.lower() for s in _SECRET_KEYS)
                    else _redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    return value


def _event_hash(record: dict) -> str:
    payload = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(
        (record.get("prev_hash", GENESIS_HASH) + canonical).encode("utf-8")
    ).hexdigest()


def verify_chain(path: str) -> dict:
    """Return {valid, events, error}; detects edits/deletions/reordering."""
    prev = GENESIS_HASH
    count = 0
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {"valid": True, "events": 0, "error": None}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return {"valid": False, "events": count,
                    "error": f"line {number}: invalid JSON: {exc}"}
        if "hash" not in record:
            return {"valid": False, "events": count,
                    "error": f"line {number}: missing hash (legacy/unverified)"}
        if record.get("prev_hash") != prev:
            return {"valid": False, "events": count,
                    "error": f"line {number}: prev_hash mismatch (tampered/deleted)"}
        if _event_hash(record) != record["hash"]:
            return {"valid": False, "events": count,
                    "error": f"line {number}: hash mismatch (tampered)"}
        prev = record["hash"]
        count += 1
    return {"valid": True, "events": count, "error": None}


class AuditLogger:
    def __init__(self, path: str, correlation_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("patch-pulse")
        self.correlation_id = correlation_id or uuid.uuid4().hex
        self._lock = threading.Lock()
        self._prev_hash = self._last_hash()

    def _last_hash(self) -> str:
        try:
            lines = [l for l in self.path.read_text(encoding="utf-8").splitlines()
                     if l.strip()]
            if lines:
                return json.loads(lines[-1]).get("hash", GENESIS_HASH)
        except Exception:
            pass
        return GENESIS_HASH

    def event(self, action: str, **fields) -> dict:
        with self._lock:
            record = {
                "event_id": uuid.uuid4().hex,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "correlation_id": fields.pop("correlation_id", self.correlation_id),
                "action": action,
                "event": action,
                **_redact(fields),
                "prev_hash": self._prev_hash,
            }
            record["hash"] = _event_hash(record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, default=str) + os.linesep)
            self._prev_hash = record["hash"]
        self.logger.info("%s %s", action,
                         {k: v for k, v in record.items()
                          if k not in ("hash", "prev_hash")})
        return record
