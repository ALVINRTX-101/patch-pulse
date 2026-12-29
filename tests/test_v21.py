"""v2.1 architecture checklist tests."""
import json

import pytest

from app.audit.logger import AuditLogger, verify_chain
from app.execution_guard import ExecutionGuard
from app.governance.decision import (AWAITING_APPROVAL, AUTHORIZED, DENIED,
                                     DRY_RUN, MANUAL_GATE, RemediationContext,
                                     authorize_remediation)
from app.governance.policy import GovernancePolicy
from app.idempotency import make_idempotency_key
from app.models import Vulnerability
from app.remediation.orchestrator import RemediationOrchestrator
from app.rollback import build_rollback_plan
from app.state_machine import InvalidTransition, RemediationRecord, State
from app.verification import VerificationService


class Settings:
    dry_run = False
    audit_file = "/tmp/patch-pulse-v21-audit.jsonl"
    allowed_environments = frozenset({"dev", "staging"})
    allow_production = False
    ansible_timeout = 30
    retry_attempts = 1
    retry_backoff = 1
    jira_base_url = None
    jira_api_token = None
    jira_user_email = None
    jira_project_key = "SEC"
    jira_change_issue_type = "Change"


class Audit:
    def __init__(self):
        self.events = []

    def event(self, action, **kw):
        self.events.append((action, kw))
        return {"action": action, **kw}


class FakeAnsible:
    def __init__(self, success=True):
        self.success, self.calls = success, 0

    def run(self, playbook, inventory, extra_vars):
        self.calls += 1
        return {"success": self.success, "dry_run": False}


def make(**o):
    d = dict(vulnerability_id="CVE-1", asset="host1", environment="dev",
             severity="medium", asset_class="application-server",
             package="openssl", fixed_version="1.2.3")
    d.update(o)
    return Vulnerability(**d)


@pytest.fixture(scope="module")
def policy():
    return GovernancePolicy.from_file("config/config.yaml")


def orch(policy, ansible=None, verification=None, dry=False, **ctx):
    settings = Settings()
    settings.dry_run = dry
    context = RemediationContext(dry_run=dry, **ctx)
    return RemediationOrchestrator(settings, policy, Audit(), context=context,
                                   ansible=ansible or FakeAnsible(),
                                   verification=verification)


# --- governance decision checklist ---
def test_linux_without_config_is_dry_run(policy):
    d = authorize_remediation(policy, make(), Settings(),
                              RemediationContext(dry_run=True))
    assert d.status == DRY_RUN and not d.may_execute


def test_tier1_outside_allowlist_denied(policy):
    d = authorize_remediation(policy, make(environment="qa"), Settings(),
                              RemediationContext(dry_run=False))
    assert d.status == DENIED and d.tier == 1


def test_tier1_allowlisted_authorized_with_rollback_and_key(policy):
    d = authorize_remediation(policy, make(), Settings(),
                              RemediationContext(dry_run=False))
    assert d.status == AUTHORIZED and d.may_execute
    assert d.idempotency_key.startswith("pp-")
    assert d.rollback_plan["steps"]


def test_tier2_without_jira_approval_waits(policy):
    d = authorize_remediation(policy, make(severity="high", environment="staging"),
                              Settings(), RemediationContext(dry_run=False))
    assert d.status == AWAITING_APPROVAL


def test_tier2_with_approved_change_authorized(policy):
    # v2.1 hardening: reference must be verified against Jira.
    verifier = lambda ref, vuln: {"approved": True, "ref": ref,
                                  "reasons": ["verified"]}
    d = authorize_remediation(policy, make(severity="high", environment="staging"),
                              Settings(), RemediationContext(
                                  dry_run=False, jira_approval_ref="SEC-9"),
                              jira_verifier=verifier)
    assert d.status == AUTHORIZED and d.approval_ref == "SEC-9"
    # Unverified reference alone no longer authorises.
    d = authorize_remediation(policy, make(severity="high", environment="staging"),
                              Settings(), RemediationContext(
                                  dry_run=False, jira_approval_ref="SEC-9"))
    assert d.status == AWAITING_APPROVAL


def test_tier3_without_cab_waits_and_with_cab_manual_gate(policy):
    v = make(severity="critical", environment="staging")
    assert authorize_remediation(policy, v, Settings(),
                                 RemediationContext(dry_run=False)).status == AWAITING_APPROVAL
    d = authorize_remediation(policy, v, Settings(), RemediationContext(
        dry_run=False, cab_approval_ref="CAB-1"))
    assert d.status == MANUAL_GATE and not d.may_execute


def test_production_disabled_by_default(policy):
    d = authorize_remediation(policy, make(severity="high", environment="production"),
                              Settings(), RemediationContext(
                                  dry_run=False, jira_approval_ref="SEC-9"))
    assert d.status == DENIED


# --- execution guard ---
def test_guard_rejects_shell_injection_and_bad_inventory():
    guard = ExecutionGuard({"dev", "staging"})
    assert not guard.check(make(asset="host1;rm -rf /"), 1).allowed
    assert not guard.check(make(package="$(id)"), 1).allowed
    assert not guard.check(make(), 1, inventory="ansible/inventory/production").allowed
    assert not guard.check(make(), 1, playbook="evil.yml").allowed
    assert guard.check(make(), 1, inventory="ansible/inventory/dev").allowed
    with pytest.raises(ValueError):
        ExecutionGuard.assert_argument_list("ansible-playbook; id")


# --- state machine ---
def test_state_machine_transitions():
    r = RemediationRecord("CVE-1")
    for s in (State.CLASSIFIED, State.AUTHORIZED, State.EXECUTING,
              State.VERIFYING, State.COMPLETED):
        r.transition(s)
    assert r.state == State.COMPLETED and len(r.history) == 5
    with pytest.raises(InvalidTransition):
        RemediationRecord("X").transition(State.COMPLETED)


# --- orchestrator: execution / verification / rollback / duplicates ---
def test_ansible_failure_is_failed_with_rollback(policy):
    result = orch(policy, ansible=FakeAnsible(success=False)).process(make())
    assert result["success"] is False and result["state"] == "FAILED"
    assert result["rollback_required"] is True and result["rollback_plan"]["steps"]


def test_verification_failure_never_completed(policy):
    svc = VerificationService(probe=lambda v, r: False)
    result = orch(policy, verification=svc).process(make())
    assert result["success"] is False
    assert result["status"] == "VERIFICATION_FAILED"
    assert result["state"] == "ROLLBACK_REQUIRED"
    assert result["rollback_required"] is True


def test_verified_success_completes(policy):
    svc = VerificationService(probe=lambda v, r: {"passed": True,
                                                   "evidence": {"version": "1.2.3"}})
    result = orch(policy, verification=svc).process(make())
    assert result["success"] is True and result["state"] == "COMPLETED"
    assert result["verification"]["passed"] is True


def test_duplicate_request_does_not_reexecute(policy):
    ansible = FakeAnsible()
    o = orch(policy, ansible=ansible)
    first, second = o.process(make()), o.process(make())
    assert ansible.calls == 1 and second["duplicate"] is True
    assert first["idempotency_key"] == second["idempotency_key"]


def test_tier3_cab_approved_manual_gate_no_execution(policy):
    ansible = FakeAnsible()
    result = orch(policy, ansible=ansible, cab_approval_ref="CAB-1").process(
        make(severity="critical", environment="staging"))
    assert result["status"] == "MANUAL_EXECUTION_GATE" and ansible.calls == 0


def test_missing_jira_credentials_clear_error(policy):
    result = orch(policy).process(make(severity="high", environment="staging"))
    assert result["success"] is False
    assert "Jira configuration is incomplete" in result["error"]


def test_dry_run_tier1_planned_not_completed(policy):
    result = orch(policy, dry=True).process(make())
    assert result["status"] == "DRY_RUN" and result["state"] == "PLANNED"


def test_idempotency_key_stable_and_rollback_plan():
    assert make_idempotency_key(make()) == make_idempotency_key(make())
    assert make_idempotency_key(make()) != make_idempotency_key(make(asset="h2"))
    assert len(build_rollback_plan(make()).steps) >= 4


# --- audit hash chain ---
def test_audit_hash_chain_and_tamper_detection(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLogger(path, correlation_id="corr-1")
    log.event("remediation_started", vulnerability_id="CVE-1", tier=1,
              jira_api_token="should-not-appear")
    log.event("verification_completed", vulnerability_id="CVE-1", passed=True)
    assert verify_chain(path) == {"valid": True, "events": 2, "error": None}
    text = (tmp_path / "audit.jsonl").read_text()
    assert "should-not-appear" not in text and "[redacted]" in text
    lines = text.splitlines()
    record = json.loads(lines[0])
    assert record["event_id"] and record["correlation_id"] == "corr-1"
    record["tier"] = 3  # tamper
    (tmp_path / "audit.jsonl").write_text(
        json.dumps(record) + "\n" + lines[1] + "\n")
    result = verify_chain(path)
    assert result["valid"] is False and "hash mismatch" in result["error"]
