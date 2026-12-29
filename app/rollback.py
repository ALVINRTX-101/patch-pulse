"""Rollback plan + executor (v2.1 hardening).

Plan is defined before execution. ``RollbackExecutor`` actually recovers:
dry-run by default (returns the argv command, executes nothing); real
execution is argv-list only (shell=False), validated by the execution
guard, and refuses to run without a captured pre-change version.
Runner is injectable for disposable-VM tests.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$")
_SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-:~]*$")


@dataclass(frozen=True)
class RollbackPlan:
    vulnerability_id: str
    asset: str
    package: str
    fixed_version: str
    steps: tuple[str, ...]
    trigger: str = "verification failure or execution failure after change"
    previous_version: str | None = None

    def to_dict(self) -> dict:
        return {"vulnerability_id": self.vulnerability_id, "asset": self.asset,
                "package": self.package, "fixed_version": self.fixed_version,
                "previous_version": self.previous_version,
                "trigger": self.trigger, "steps": list(self.steps)}


def build_rollback_plan(vuln, previous_version: str | None = None) -> RollbackPlan:
    restore = (f"Restore {vuln.package} to pre-change version "
               f"{previous_version} (package-manager downgrade)"
               if previous_version else
               f"Restore {vuln.package} to the pre-change version captured "
               f"before patching (snapshot/package-manager downgrade; "
               f"never force {vuln.fixed_version})")
    return RollbackPlan(
        vulnerability_id=vuln.vulnerability_id, asset=vuln.asset,
        package=vuln.package, fixed_version=vuln.fixed_version,
        previous_version=previous_version,
        steps=(
            f"Stop further changes on {vuln.asset}; record current {vuln.package} version",
            restore,
            "Restart/reload only the affected service and check its health",
            f"Re-verify {vuln.asset}: service healthy and vulnerability state re-classified",
            "Notify approver (Jira/CAB as applicable) and keep audit evidence attached",
        ),
    )


def rollback_command(package: str, previous_version: str,
                     package_manager: str = "apt") -> list[str]:
    if not _SAFE.match(str(package)) or not _SAFE_VERSION.match(str(previous_version)):
        raise ValueError("unsafe package/version for rollback command")
    if package_manager == "apt":
        return ["apt-get", "install", "-y",
                "--allow-downgrades", f"{package}={previous_version}"]
    if package_manager in ("dnf", "yum"):
        return [package_manager, "downgrade", "-y",
                f"{package}-{previous_version}"]
    raise ValueError(f"unsupported package manager {package_manager!r}")


def _local_runner(argv: list[str]):
    completed = subprocess.run(argv, capture_output=True, text=True,
                               timeout=600, check=False, shell=False)
    return completed.returncode, completed.stdout, completed.stderr


class RollbackExecutor:
    """Execute (or dry-run) a rollback under the execution guard."""

    def __init__(self, runner=None, dry_run: bool = True,
                 package_manager: str = "apt", guard=None):
        self.runner = runner or _local_runner
        self.dry_run = dry_run
        self.package_manager = package_manager
        self.guard = guard

    def execute(self, vuln, plan: RollbackPlan | None = None,
                previous_version: str | None = None, tier: int = 1) -> dict:
        plan = plan or build_rollback_plan(vuln, previous_version)
        previous = previous_version or plan.previous_version
        base = {"vulnerability_id": vuln.vulnerability_id, "asset": vuln.asset,
                "package": vuln.package, "previous_version": previous,
                "plan": plan.to_dict()}
        if self.guard is not None:
            result = self.guard.check(vuln, tier)
            if not result.allowed and not self.dry_run:
                return {**base, "success": False, "executed": False,
                        "dry_run": self.dry_run,
                        "error": "rollback blocked by execution guard: "
                                 + "; ".join(result.reasons)}
        if not previous:
            return {**base, "success": False, "executed": False,
                    "dry_run": self.dry_run,
                    "error": "no pre-change version captured; refusing to "
                             "guess a rollback version (restore from "
                             "snapshot instead)"}
        try:
            command = rollback_command(vuln.package, previous,
                                       self.package_manager)
        except ValueError as exc:
            return {**base, "success": False, "executed": False,
                    "dry_run": self.dry_run, "error": str(exc)}
        from app.execution_guard import ExecutionGuard
        command = ExecutionGuard.assert_argument_list(command)
        if self.dry_run:
            return {**base, "success": True, "executed": False,
                    "dry_run": True, "command": command,
                    "message": "dry-run rollback: nothing executed"}
        try:
            rc, stdout, stderr = self.runner(command)
        except Exception as exc:
            return {**base, "success": False, "executed": True,
                    "dry_run": False, "command": command,
                    "error": f"{type(exc).__name__}: {exc}"}
        return {**base, "success": rc == 0, "executed": True,
                "dry_run": False, "command": command, "returncode": rc,
                "stdout": (stdout or "")[-4000:],
                "stderr": (stderr or "")[-4000:]}
