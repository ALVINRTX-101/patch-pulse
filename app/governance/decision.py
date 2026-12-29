"""Central governance authorisation (v2.1).

The CLI never decides whether remediation is authorised and never calls
Ansible/Jira directly: it builds a RemediationContext and this function
returns a structured Decision. Creating a Jira ticket is NOT approval —
Tier 2 requires an approved change reference; Tier 3 requires a CAB
approval reference and even then only reaches a manual execution gate.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.execution_guard import ExecutionGuard
from app.idempotency import make_idempotency_key
from app.rollback import build_rollback_plan

# Decision statuses
DRY_RUN = "DRY_RUN"
AUTHORIZED = "AUTHORIZED"
AWAITING_APPROVAL = "AWAITING_APPROVAL"
MANUAL_GATE = "MANUAL_GATE"
DENIED = "DENIED"


@dataclass(frozen=True)
class RemediationContext:
    dry_run: bool = True
    actor: str = "operator"
    jira_approval_ref: str | None = None   # approved change, e.g. "SEC-123"
    cab_approval_ref: str | None = None    # CAB approval reference
    correlation_id: str | None = None

    @classmethod
    def from_settings(cls, settings, **overrides) -> "RemediationContext":
        values = {"dry_run": bool(getattr(settings, "dry_run", True))}
        values.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**values)


@dataclass(frozen=True)
class Decision:
    status: str
    tier: int
    vulnerability_id: str
    reasons: tuple[str, ...] = ()
    approval_ref: str | None = None
    idempotency_key: str = ""
    rollback_plan: dict = field(default_factory=dict)

    @property
    def may_execute(self) -> bool:
        return self.status == AUTHORIZED

    def to_dict(self) -> dict:
        return {"status": self.status, "tier": self.tier,
                "vulnerability_id": self.vulnerability_id,
                "reasons": list(self.reasons),
                "approval_ref": self.approval_ref,
                "idempotency_key": self.idempotency_key,
                "rollback_plan": self.rollback_plan}


def authorize_remediation(policy, vuln, settings=None,
                          context: RemediationContext | None = None,
                          guard: ExecutionGuard | None = None) -> Decision:
    context = context or RemediationContext.from_settings(settings)
    tier = policy.tier_for(vuln)
    guard = guard or ExecutionGuard.from_settings(settings)
    base = {"tier": tier, "vulnerability_id": vuln.vulnerability_id,
            "idempotency_key": make_idempotency_key(vuln),
            "rollback_plan": build_rollback_plan(vuln).to_dict()}

    guard_result = guard.check(vuln, tier,
                               inventory=f"ansible/inventory/{vuln.environment}")
    if context.dry_run:
        # Dry-run never executes; surface guard problems as warnings so a
        # plan can still be reviewed (incl. with no real config/creds).
        reasons = ["dry-run: nothing will be executed"]
        reasons += [f"would be denied: {r}" for r in guard_result.reasons]
        return Decision(DRY_RUN, reasons=tuple(reasons), **base)
    if not guard_result.allowed:
        return Decision(DENIED, reasons=guard_result.reasons, **base)

    if tier == 1:
        return Decision(AUTHORIZED,
                        reasons=("Tier 1 allowlisted environment",), **base)
    if tier == 2:
        if not context.jira_approval_ref:
            return Decision(
                AWAITING_APPROVAL,
                reasons=("Tier 2 requires an approved Jira Standard Change; "
                         "creating a ticket is not approval",), **base)
        return Decision(AUTHORIZED, approval_ref=context.jira_approval_ref,
                        reasons=("Tier 2 approved Jira change verified by reference",),
                        **base)
    # Tier 3
    if not context.cab_approval_ref:
        return Decision(AWAITING_APPROVAL,
                        reasons=("Tier 3 requires CAB approval; no auto-execution",),
                        **base)
    return Decision(MANUAL_GATE, approval_ref=context.cab_approval_ref,
                    reasons=("Tier 3 CAB approved: manual execution gate only, "
                             "Patch Pulse does not auto-execute",), **base)
