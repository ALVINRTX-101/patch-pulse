"""Structured, tamper-evident audit log (v2.1 hardening).

Each event gets event_id, UTC timestamp, correlation_id, a monotonic
``seq`` and a SHA-256 hash chained to the previous event. Appends hold
an inter-process file lock (fcntl.flock on ``<path>.lock``) and re-read
the chain head under the lock, so concurrent writers cannot fork the
chain or duplicate seq. ``verify_chain`` detects edits, deletions,
reordering, seq gaps/duplicates and (with expected_head/expected_events)
truncation. Secrets are redacted recursively. Ship to protected/remote
storage in production for true immutability.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import threading
import uuid
from contextlib import contextmanager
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


def verify_chain(path: str, expected_events: int | None = None,
                 expected_head: str | None = None) -> dict:
    """Return {valid, events, error}; detects tamper/deletion/truncation."""
    prev = GENESIS_HASH
    count = 0
    expected_seq = None
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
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
        seq = record.get("seq")
        if seq is not None:
            if expected_seq is not None and seq != expected_seq:
                return {"valid": False, "events": count,
                        "error": f"line {number}: seq gap/duplicate "
                                 f"(expected {expected_seq}, got {seq}; "
                                 "deleted or concurrent-write corruption)"}
            expected_seq = seq + 1
        prev = record["hash"]
        count += 1
    if expected_events is not None and count != expected_events:
        return {"valid": False, "events": count,
                "error": f"event count {count} != expected {expected_events} "
                         "(truncated or extended log)"}
    if expected_head is not None and prev != expected_head:
        return {"valid": False, "events": count,
                "error": "head hash mismatch (truncated or replaced log)"}
    return {"valid": True, "events": count, "error": None}


class AuditLogger:
    def __init__(self, path: str, correlation_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("patch-pulse")
        self.correlation_id = correlation_id or uuid.uuid4().hex
        self._lock = threading.Lock()

    @contextmanager
    def _file_lock(self):
        lock_path = str(self.path) + ".lock"
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _head(self):
        """(prev_hash, next_seq) re-read under the file lock."""
        try:
            lines = [l for l in self.path.read_text(encoding="utf-8").splitlines()
                     if l.strip()]
            if lines:
                last = json.loads(lines[-1])
                seq = last.get("seq")
                return last.get("hash", GENESIS_HASH), (seq + 1 if isinstance(seq, int)
                                                        else len(lines) + 1)
        except Exception:
            pass
        return GENESIS_HASH, 1

    def event(self, action: str, **fields) -> dict:
        with self._lock, self._file_lock():
            prev_hash, seq = self._head()
            record = {
                "event_id": uuid.uuid4().hex,
                "seq": seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "correlation_id": fields.pop("correlation_id", self.correlation_id),
                "action": action,
                "event": action,
                **_redact(fields),
                "prev_hash": prev_hash,
            }
            record["hash"] = _event_hash(record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, default=str) + os.linesep)
                fh.flush()
                os.fsync(fh.fileno())
        self.logger.info("%s %s", action,
                         {k: v for k, v in record.items()
                          if k not in ("hash", "prev_hash")})
        return record
