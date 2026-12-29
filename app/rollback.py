"""Rollback plan (v2.1): defined before execution, used on failure."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RollbackPlan:
    vulnerability_id: str
    asset: str
    package: str
    fixed_version: str
    steps: tuple[str, ...]
    trigger: str = "verification failure or execution failure after change"

    def to_dict(self) -> dict:
        return {"vulnerability_id": self.vulnerability_id, "asset": self.asset,
                "package": self.package, "fixed_version": self.fixed_version,
                "trigger": self.trigger, "steps": list(self.steps)}


def build_rollback_plan(vuln) -> RollbackPlan:
    return RollbackPlan(
        vulnerability_id=vuln.vulnerability_id, asset=vuln.asset,
        package=vuln.package, fixed_version=vuln.fixed_version,
        steps=(
            f"Stop further changes on {vuln.asset}; record current {vuln.package} version",
            f"Restore {vuln.package} to the pre-change version captured before patching "
            f"(snapshot/package-manager downgrade; never force {vuln.fixed_version})",
            "Restart/reload only the affected service and check its health",
            f"Re-verify {vuln.asset}: service healthy and vulnerability state re-classified",
            "Notify approver (Jira/CAB as applicable) and keep audit evidence attached",
        ),
    )
