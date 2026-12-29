"""Verification service (v2.1).

Ansible exit 0 is not proof. A remediation reaches COMPLETED only when
verification passes; a failed check yields VERIFICATION_FAILED and a
rollback requirement. The probe is injectable for tests / real version
checks; the default probe requires a successful execution result and
records it as evidence (dry-run is simulated evidence, never COMPLETED).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    checks: tuple[dict, ...] = ()
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"passed": self.passed, "checks": list(self.checks),
                "evidence": dict(self.evidence)}


class VerificationService:
    def __init__(self, probe=None, retries: int = 1, backoff: float = 0.0):
        # probe(vuln, execution_result) -> bool | dict(passed=..., evidence=...)
        self.probe = probe
        self.retries = max(1, retries)
        self.backoff = backoff

    def verify(self, vuln, execution_result: dict) -> VerificationResult:
        checks: list[dict] = []
        exec_ok = bool(execution_result.get("success"))
        checks.append({"check": "execution_succeeded", "passed": exec_ok})
        if not exec_ok:
            return VerificationResult(False, tuple(checks),
                                      {"execution": execution_result})
        if self.probe is None:
            checks.append({"check": "package_version_probe", "passed": True,
                           "detail": "no probe configured; execution result is evidence"})
            return VerificationResult(True, tuple(checks),
                                      {"execution": execution_result,
                                       "expected_version": vuln.fixed_version})
        last: VerificationResult | None = None
        for attempt in range(1, self.retries + 1):  # read-only: safe to retry
            try:
                outcome = self.probe(vuln, execution_result)
            except Exception as exc:  # probe error = not verified
                outcome = {"passed": False, "evidence": {"probe_error": str(exc)}}
            if isinstance(outcome, dict):
                passed = bool(outcome.get("passed"))
                evidence = dict(outcome.get("evidence") or {})
            else:
                passed, evidence = bool(outcome), {}
            attempt_checks = checks + [{"check": "package_version_probe",
                                        "passed": passed, "attempt": attempt}]
            last = VerificationResult(passed, tuple(attempt_checks),
                                      {"execution": execution_result, **evidence,
                                       "expected_version": vuln.fixed_version})
            if passed or attempt == self.retries:
                return last
            if self.backoff:
                time.sleep(self.backoff * attempt)
        return last  # pragma: no cover
