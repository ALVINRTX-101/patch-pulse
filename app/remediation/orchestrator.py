"""Remediation workflow service (v2.1).

Flow: classify -> central authorize_remediation() -> state machine ->
execution guard (inside authorize, re-checked before run) -> execute ->
verify -> COMPLETED only if verification passes. Duplicate requests
(same idempotency key) return the first result without re-executing.
Backward-compatible result keys: success, vulnerability_id, tier,
status/result/change/error; v2.1 adds state, decision, idempotency_key,
rollback_plan, verification, state_history.
"""
import time

from app.execution_guard import ExecutionGuard
from app.governance.decision import (AWAITING_APPROVAL, DENIED, DRY_RUN,
                                     MANUAL_GATE, RemediationContext,
                                     authorize_remediation)
from app.idempotency import (IdempotencyStore, PersistentIdempotencyStore,
                             make_idempotency_key)
from app.remediation.ansible import AnsibleRunner
from app.remediation.jira import (DEFAULT_APPROVED_STATUSES, JiraClient,
                                  verify_issue_payload)
from app.rollback import RollbackExecutor, build_rollback_plan
from app.state_machine import RemediationRecord, State
from app.verification import VerificationService


class RemediationOrchestrator:
    def __init__(self, settings, policy, audit, context=None,
                 verification: VerificationService | None = None,
                 idempotency=None,
                 ansible=None, jira_client=None, jira_verifier=None,
                 rollback_executor=None, previous_version: str | None = None):
        self.settings = settings
        self.policy = policy
        self.audit = audit
        self.context = context or RemediationContext.from_settings(settings)
        self.verification = verification or VerificationService()
        if idempotency is not None:
            self.idempotency = idempotency
        elif getattr(settings, "idempotency_file", None):
            # Persistent across restarts in real (CLI) runs.
            self.idempotency = PersistentIdempotencyStore(
                settings.idempotency_file)
        else:
            self.idempotency = IdempotencyStore()
        self._jira_verifier = jira_verifier
        self.rollback_executor = rollback_executor
        self.previous_version = previous_version
        self.guard = ExecutionGuard.from_settings(settings)
        self.ansible = ansible or AnsibleRunner(
            getattr(settings, "ansible_timeout", 1800),
            getattr(settings, "dry_run", True))
        self._jira_client = jira_client

    def _make_jira_client(self):
        if self._jira_client is not None:
            return self._jira_client
        return JiraClient(
            getattr(self.settings, "jira_base_url", None),
            getattr(self.settings, "jira_api_token", None),
            getattr(self.settings, "jira_user_email", None),
            getattr(self.settings, "jira_project_key", "SEC"),
            getattr(self.settings, "jira_change_issue_type", "Change"),
            approved_statuses=getattr(
                self.settings, "jira_verify_status_names",
                DEFAULT_APPROVED_STATUSES))

    def _verify_jira(self, ref, vuln):
        """Fail-closed Jira approval verification (mockable client)."""
        if self._jira_verifier is not None:
            return self._jira_verifier(ref, vuln)
        client = self._make_jira_client()
        if hasattr(client, "verify_approval"):
            return client.verify_approval(ref, vuln)
        if hasattr(client, "get_issue"):
            try:
                payload = client.get_issue(ref)
            except Exception as exc:
                return {"approved": False, "ref": ref, "reasons": [
                    f"cannot verify Jira change {ref}: {exc}; failing closed"]}
            return verify_issue_payload(
                ref, payload, vuln,
                approved_statuses=getattr(
                    self.settings, "jira_verify_status_names",
                    DEFAULT_APPROVED_STATUSES),
                issue_type=getattr(self.settings,
                                   "jira_change_issue_type", None))
        return {"approved": False, "ref": ref, "reasons": [
            "no Jira verification client configured; failing closed"]}

    def _rollback(self, vuln, tier):
        """Dry-run preview by default; real only via injected executor."""
        executor = self.rollback_executor or RollbackExecutor(
            dry_run=True, guard=self.guard)
        plan = build_rollback_plan(vuln, self.previous_version)
        outcome = executor.execute(vuln, plan=plan, tier=tier)
        self.audit.event("rollback_executed" if outcome.get("executed")
                         else "rollback_preview",
                         vulnerability_id=vuln.vulnerability_id,
                         asset=vuln.asset, rollback=outcome)
        return outcome

    # -- public ---------------------------------------------------------
    def process(self, vuln, context: RemediationContext | None = None):
        context = context or self.context
        key = make_idempotency_key(vuln)
        cached = self.idempotency.get(key)
        if cached is not None:
            self.audit.event("duplicate_suppressed",
                             vulnerability_id=vuln.vulnerability_id,
                             idempotency_key=key, actor=context.actor)
            return {**cached, "duplicate": True}
        claim = getattr(self.idempotency, "claim", None)
        if claim is not None and not claim(key):
            cached = self.idempotency.get(key)
            if cached is not None:
                return {**cached, "duplicate": True}
            self.audit.event("duplicate_in_progress",
                             vulnerability_id=vuln.vulnerability_id,
                             idempotency_key=key, actor=context.actor)
            return {"success": False, "duplicate": True,
                    "vulnerability_id": vuln.vulnerability_id,
                    "status": "DUPLICATE_IN_PROGRESS",
                    "idempotency_key": key,
                    "error": "same remediation already in progress "
                             "(possibly from before a restart); not re-executed"}

        record = RemediationRecord(vuln.vulnerability_id)
        decision = authorize_remediation(self.policy, vuln, self.settings,
                                         context, guard=self.guard,
                                         jira_verifier=self._verify_jira)
        tier = decision.tier
        record.transition(State.CLASSIFIED, f"tier {tier}")
        self.audit.event("governance_classified",
                         vulnerability_id=vuln.vulnerability_id, asset=vuln.asset,
                         environment=vuln.environment, severity=vuln.severity,
                         tier=tier, actor=context.actor,
                         idempotency_key=key, decision=decision.to_dict())
        try:
            result = self._dispatch(vuln, decision, record, context)
        except Exception as exc:
            if record.state not in (State.FAILED, State.COMPLETED):
                try:
                    record.transition(State.FAILED, str(exc))
                except Exception:
                    pass
            self.audit.event("remediation_failed",
                             vulnerability_id=vuln.vulnerability_id,
                             asset=vuln.asset, error=str(exc),
                             state=record.state.value, idempotency_key=key)
            result = {"success": False, "vulnerability_id": vuln.vulnerability_id,
                      "tier": tier, "error": str(exc)}
        result.setdefault("state", record.state.value)
        result.setdefault("state_history", record.history)
        result.setdefault("decision", decision.to_dict())
        result.setdefault("idempotency_key", key)
        result.setdefault("rollback_plan", decision.rollback_plan)
        # Persist only outcomes that executed/attempted execution.
        # Dry-run / awaiting-approval / manual-gate / denied release the
        # claim so a later approved real run is not suppressed forever.
        if result.get("status") in ("DRY_RUN", "CHANGE_REQUEST_REQUIRED",
                                    "CAB_APPROVAL_REQUIRED",
                                    "MANUAL_EXECUTION_GATE", "DENIED"):
            release = getattr(self.idempotency, "release", None)
            if release is not None:
                release(key)
        else:
            self.idempotency.put(key, result)
        return result

    # -- dispatch by structured decision, never by CLI tier logic -------
    def _dispatch(self, vuln, decision, record, context):
        tier = decision.tier
        if decision.status == DENIED:
            record.transition(State.REJECTED, "; ".join(decision.reasons))
            self.audit.event("remediation_denied",
                             vulnerability_id=vuln.vulnerability_id,
                             tier=tier, reasons=list(decision.reasons))
            return {"success": False, "vulnerability_id": vuln.vulnerability_id,
                    "tier": tier, "status": "DENIED",
                    "error": "; ".join(decision.reasons)}
        if decision.status == DRY_RUN:
            record.transition(State.PLANNED, "dry-run plan")
            if tier == 2:
                change = {"dry_run": True,
                          "message": "Jira Standard Change would be created"}
                self.audit.event("tier2_change_created",
                                 vulnerability_id=vuln.vulnerability_id,
                                 asset=vuln.asset, change=change, dry_run=True)
                return {"success": True, "vulnerability_id": vuln.vulnerability_id,
                        "tier": 2, "status": "CHANGE_REQUEST_REQUIRED",
                        "change": change}
            if tier == 3:
                return self._tier3_gate(vuln, record, decision, planned=True)
            result = self._run_ansible(vuln)  # AnsibleRunner dry-run: no exec
            self.audit.event("tier1_remediation",
                             vulnerability_id=vuln.vulnerability_id,
                             asset=vuln.asset, result=result, dry_run=True)
            return {"success": bool(result.get("success")),
                    "vulnerability_id": vuln.vulnerability_id, "tier": 1,
                    "status": "DRY_RUN", "result": result}
        if decision.status == AWAITING_APPROVAL:
            record.transition(State.AWAITING_APPROVAL, "; ".join(decision.reasons))
            if tier == 2:
                return self._tier2_create_change(vuln, record, decision)
            return self._tier3_gate(vuln, record, decision)
        if decision.status == MANUAL_GATE:
            record.transition(State.AUTHORIZED, "CAB approved, manual gate")
            self.audit.event("tier3_manual_gate",
                             vulnerability_id=vuln.vulnerability_id,
                             approval_ref=decision.approval_ref)
            return {"success": True, "vulnerability_id": vuln.vulnerability_id,
                    "tier": 3, "status": "MANUAL_EXECUTION_GATE",
                    "approval_ref": decision.approval_ref,
                    "message": "CAB approved. Manual execution only; "
                               "no remediation was auto-executed."}
        # AUTHORIZED (Tier 1, or Tier 2 with approved change)
        record.transition(State.AUTHORIZED, "; ".join(decision.reasons))
        return self._execute_and_verify(vuln, decision, record, context)

    def _tier3_gate(self, vuln, record, decision, planned=False):
        if record.state == State.CLASSIFIED:
            record.transition(State.AWAITING_APPROVAL, "CAB approval required")
        self.audit.event("tier3_cab_required",
                         vulnerability_id=vuln.vulnerability_id,
                         asset=vuln.asset, severity=vuln.severity)
        return {"success": True, "vulnerability_id": vuln.vulnerability_id,
                "tier": 3, "status": "CAB_APPROVAL_REQUIRED",
                "message": "No remediation was executed."}

    def _tier2_create_change(self, vuln, record, decision):
        client = self._make_jira_client()
        # Raises a clear configuration error if credentials are missing.
        change = client.create_standard_change(
            vuln, idempotency_key=decision.idempotency_key)
        self.audit.event("tier2_change_created",
                         vulnerability_id=vuln.vulnerability_id,
                         asset=vuln.asset, change=change,
                         idempotency_key=decision.idempotency_key)
        return {"success": True, "vulnerability_id": vuln.vulnerability_id,
                "tier": 2, "status": "CHANGE_REQUEST_REQUIRED", "change": change}

    def _run_ansible(self, vuln):
        inventory = f"ansible/inventory/{vuln.environment}"
        playbook = "ansible/patch_linux.yml"
        guard = self.guard.check(vuln, self.policy.tier_for(vuln),
                                 playbook=playbook, inventory=inventory)
        # In dry-run the guard result was already surfaced as a warning.
        if not guard.allowed and not self.context.dry_run:
            raise PermissionError("; ".join(guard.reasons))
        return self._with_retry(lambda: self.ansible.run(
            playbook, inventory,
            {"target_host": vuln.asset, "package_name": vuln.package,
             "fixed_version": vuln.fixed_version}))

    def _execute_and_verify(self, vuln, decision, record, context):
        record.transition(State.EXECUTING, f"tier {decision.tier} authorized")
        self.audit.event("remediation_started",
                         vulnerability_id=vuln.vulnerability_id, asset=vuln.asset,
                         tier=decision.tier, environment=vuln.environment,
                         dry_run=False, actor=context.actor,
                         approval_ref=decision.approval_ref,
                         idempotency_key=decision.idempotency_key)
        result = self._run_ansible(vuln)
        self.audit.event("tier_remediation_executed",
                         vulnerability_id=vuln.vulnerability_id,
                         asset=vuln.asset, tier=decision.tier, result=result)
        if not result.get("success"):
            record.transition(State.FAILED, "ansible execution failed")
            return {"success": False, "vulnerability_id": vuln.vulnerability_id,
                    "tier": decision.tier, "status": "FAILED", "result": result,
                    "rollback_required": True,
                    "rollback_execution": self._rollback(vuln, decision.tier)}
        record.transition(State.VERIFYING, "post-remediation verification")
        verification = self.verification.verify(vuln, result)
        self.audit.event("verification_completed",
                         vulnerability_id=vuln.vulnerability_id,
                         passed=verification.passed,
                         verification=verification.to_dict())
        if not verification.passed:
            record.transition(State.VERIFICATION_FAILED,
                              "verification failed; never marked completed")
            record.transition(State.ROLLBACK_REQUIRED, "rollback plan required")
            return {"success": False, "vulnerability_id": vuln.vulnerability_id,
                    "tier": decision.tier, "status": "VERIFICATION_FAILED",
                    "result": result, "verification": verification.to_dict(),
                    "rollback_required": True,
                    "rollback_execution": self._rollback(vuln, decision.tier)}
        record.transition(State.COMPLETED, "verified")
        return {"success": True, "vulnerability_id": vuln.vulnerability_id,
                "tier": decision.tier, "status": "COMPLETED", "result": result,
                "verification": verification.to_dict()}

    def _with_retry(self, operation):
        # Retry transient exceptions only; a completed-but-failed Ansible
        # run is inspected (FAILED state), not blindly repeated.
        attempts = max(1, int(getattr(self.settings, "retry_attempts", 1)))
        backoff = float(getattr(self.settings, "retry_backoff", 1))
        last_error = None
        for attempt in range(1, attempts + 1):
            try:
                return operation()
            except Exception as exc:
                last_error = exc
                if attempt == attempts:
                    raise
                time.sleep(backoff ** (attempt - 1))
        raise last_error
