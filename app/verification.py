"""Verification service (v2.1 hardening).

Ansible exit 0 is not proof. COMPLETED requires a real package-version
probe: ``PackageVersionProbe`` asks dpkg (``dpkg-query``) or rpm
(``rpm -q``) for the installed version via an injectable argv runner
(mockable; point it at a disposable VM / Ansible ad-hoc in real use)
and compares it with the fixed version. No probe evidence = not
verified. A failed check yields VERIFICATION_FAILED + rollback.
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field

_SAFE_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$")


def _split_version(version: str):
    text = str(version).strip()
    epoch = 0
    if ":" in text:
        head, text = text.split(":", 1)
        epoch = int(head) if head.isdigit() else 0
    upstream, _, revision = text.rpartition("-")
    if not upstream:
        upstream, revision = text, ""
    return epoch, upstream, revision


def _compare_part(a: str, b: str) -> int:
    """Debian-style segment compare (numeric runs compare numerically)."""
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        na = nb = ""
        while ia < len(a) and not a[ia].isdigit():
            na += a[ia]; ia += 1
        while ib < len(b) and not b[ib].isdigit():
            nb += b[ib]; ib += 1
        if na != nb:
            return -1 if na < nb else 1
        da = db = ""
        while ia < len(a) and a[ia].isdigit():
            da += a[ia]; ia += 1
        while ib < len(b) and b[ib].isdigit():
            db += b[ib]; ib += 1
        if int(da or 0) != int(db or 0):
            return -1 if int(da or 0) < int(db or 0) else 1
    return 0


def compare_versions(installed: str, fixed: str) -> int:
    """-1 installed<fixed, 0 equal, 1 installed>fixed (epoch/upstream/rev)."""
    ea, ua, ra = _split_version(installed)
    eb, ub, rb = _split_version(fixed)
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_part(ua, ub) or _compare_part(ra, rb)


def _local_runner(argv: list[str]):
    completed = subprocess.run(argv, capture_output=True, text=True,
                               timeout=30, check=False, shell=False)
    return completed.returncode, completed.stdout, completed.stderr


class PackageVersionProbe:
    """Probe installed package version via dpkg-query or rpm.

    ``runner(argv) -> (returncode, stdout, stderr)`` is injectable so
    tests / disposable VMs can simulate the target package database.
    """

    def __init__(self, runner=None, package_manager: str = "auto"):
        self.runner = runner or _local_runner
        self.package_manager = package_manager

    def _query(self, package: str):
        attempts = []
        if self.package_manager in ("auto", "dpkg"):
            attempts.append(("dpkg", ["dpkg-query", "-W",
                                      "-f=${Version}", package]))
        if self.package_manager in ("auto", "rpm"):
            attempts.append(("rpm", ["rpm", "-q", "--qf",
                                     "%{VERSION}-%{RELEASE}", package]))
        errors = []
        for manager, argv in attempts:
            try:
                rc, stdout, stderr = self.runner(argv)
            except Exception as exc:  # missing binary etc.
                errors.append(f"{manager}: {type(exc).__name__}: {exc}")
                continue
            version = (stdout or "").strip().splitlines()
            version = version[0].strip() if version else ""
            if rc == 0 and version and "not installed" not in version:
                return manager, version, argv
            errors.append(f"{manager}: rc={rc} {(stderr or '').strip()[:120]}")
        return None, None, errors

    def __call__(self, vuln, execution_result: dict) -> dict:
        package = str(vuln.package)
        if not _SAFE_PACKAGE.match(package):
            return {"passed": False, "evidence": {
                "probe": "package_version", "package": package,
                "error": "unsafe package name rejected"}}
        manager, installed, detail = self._query(package)
        if installed is None:
            return {"passed": False, "evidence": {
                "probe": "package_version", "package": package,
                "expected_version": vuln.fixed_version,
                "installed_version": None,
                "error": "package not found via dpkg/rpm: "
                         + "; ".join(detail if isinstance(detail, list) else [])}}
        comparison = compare_versions(installed, vuln.fixed_version)
        return {"passed": comparison >= 0, "evidence": {
            "probe": "package_version", "package_manager": manager,
            "package": package, "installed_version": installed,
            "expected_version": vuln.fixed_version,
            "comparison": comparison,
            "detail": ("installed >= fixed" if comparison >= 0
                       else "installed version is still vulnerable")}}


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
        # Default: real dpkg/rpm package-version probe (local runner).
        # Inject probe=PackageVersionProbe(runner=...) for remote/VM targets.
        self.probe = probe if probe is not None else PackageVersionProbe()
        self.retries = max(1, retries)
        self.backoff = backoff

    def verify(self, vuln, execution_result: dict) -> VerificationResult:
        checks: list[dict] = []
        exec_ok = bool(execution_result.get("success"))
        checks.append({"check": "execution_succeeded", "passed": exec_ok})
        if not exec_ok:
            return VerificationResult(False, tuple(checks),
                                      {"execution": execution_result})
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
