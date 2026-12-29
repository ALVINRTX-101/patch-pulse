"""Idempotency keys + duplicate suppression (v2.1 hardening).

In-memory store for tests/short runs; ``PersistentIdempotencyStore``
(SQLite) survives restarts so a duplicate remediation after a restart
returns the first result instead of re-executing. ``claim`` reserves a
key before execution (concurrent/restart duplicates see it as
in-progress); ``release`` frees keys for non-executing outcomes
(dry-run / awaiting approval) so a later approved run can proceed.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path


def make_idempotency_key(vuln) -> str:
    """Stable key for one remediation intent (same input -> same key)."""
    payload = {
        "vulnerability_id": vuln.vulnerability_id, "asset": vuln.asset,
        "environment": vuln.environment, "package": vuln.package,
        "fixed_version": vuln.fixed_version,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return f"pp-{digest[:32]}"


class IdempotencyStore:
    """In-process store with claim/release semantics."""

    def __init__(self):
        self._results: dict[str, dict] = {}
        self._claimed: set[str] = set()
        self._lock = threading.Lock()

    def get(self, key: str) -> dict | None:
        with self._lock:
            result = self._results.get(key)
            return dict(result) if result is not None else None

    def put(self, key: str, result: dict) -> bool:
        with self._lock:
            if key in self._results:
                return False
            self._results[key] = dict(result)
            self._claimed.discard(key)
            return True

    def claim(self, key: str) -> bool:
        """Reserve key; False if already claimed or completed."""
        with self._lock:
            if key in self._results or key in self._claimed:
                return False
            self._claimed.add(key)
            return True

    def release(self, key: str) -> None:
        with self._lock:
            self._claimed.discard(key)

    def __contains__(self, key: str) -> bool:
        with self._lock:
            return key in self._results


class PersistentIdempotencyStore:
    """SQLite-backed store: duplicates suppressed across restarts."""

    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        with self._lock, self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS idempotency ("
                "key TEXT PRIMARY KEY, status TEXT NOT NULL, "
                "result TEXT, created_at TEXT NOT NULL, updated_at TEXT)")

    def _row(self, key):
        return self._conn.execute(
            "SELECT status, result FROM idempotency WHERE key = ?",
            (key,)).fetchone()

    def get(self, key: str) -> dict | None:
        with self._lock:
            row = self._row(key)
            if not row or row[0] != "completed" or not row[1]:
                return None
            return json.loads(row[1])

    def claim(self, key: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO idempotency "
                "(key, status, result, created_at, updated_at) "
                "VALUES (?, 'in_progress', NULL, ?, ?)", (key, now, now))
            return cursor.rowcount == 1

    def put(self, key: str, result: dict) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn:
            row = self._row(key)
            if row and row[0] == "completed":
                return False
            self._conn.execute(
                "INSERT INTO idempotency (key, status, result, created_at, "
                "updated_at) VALUES (?, 'completed', ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET status='completed', "
                "result=excluded.result, updated_at=excluded.updated_at",
                (key, json.dumps(result, default=str), now, now))
            return True

    def release(self, key: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM idempotency WHERE key = ? "
                "AND status = 'in_progress'", (key,))

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
