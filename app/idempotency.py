"""Idempotency keys + duplicate suppression (v2.1)."""
from __future__ import annotations

import hashlib
import json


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
    """In-process store: a duplicate request returns the first result
    instead of re-executing Ansible / re-creating a Jira change."""

    def __init__(self):
        self._results: dict[str, dict] = {}

    def get(self, key: str) -> dict | None:
        result = self._results.get(key)
        return dict(result) if result is not None else None

    def put(self, key: str, result: dict) -> None:
        self._results.setdefault(key, dict(result))

    def __contains__(self, key: str) -> bool:
        return key in self._results
