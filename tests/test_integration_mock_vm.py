"""Integration tests on a disposable mock Linux VM (v2.1 hardening).

No real VM/network: FakeVM holds a package database; the Ansible runner
patches it, the dpkg probe reads it, rollback downgrades it. Covers the
full governed flow incl. restart-persistent idempotency and audit chain.
"""
import pytest

from app.audit.logger import AuditLogger, verify_chain
from app.execution_guard import ExecutionGuard
from app.governance.decision import RemediationContext
from app.governance.policy import GovernancePolicy
from app.idempotency import PersistentIdempotencyStore
from app.models import Vulnerability
from app.remediation.orchestrator import RemediationOrchestrator
from app.rollback import RollbackExecutor
from app.verification import PackageVersionProbe, VerificationService


class FakeVM:
    """Disposable Linux VM: package db + argv command execution."""

    def __init__(self, packages=None):
        self.packages = dict(packages or {"openssl": "1.1.1"})
        self.commands = []

    def runner(self, argv):
        """dpkg-query / apt-get against the VM package database."""
        self.commands.append(list(argv))
        if argv[0] == "dpkg-query":
            pkg = argv[-1]
            if pkg in self.packages:
                return 0, self.packages[pkg] + "\n", ""
            return 1, "", f"no packages found matching {pkg}"
        if argv[0] == "apt-get" and "install" in argv:
            spec = argv[-1]  # package=version
            pkg, _, version = spec.partition("=")
            self.packages[pkg] = version
            return 0, f"Setting up {pkg} ({version})", ""
        return 1, "", f"unknown command {argv[0]}"

    def ansible(self, vm_self=None):
        vm = self

        class Ansible:
            calls = 0

            def run(self, playbook, inventory, extra_vars):
                self.calls += 1
                vm.packages[extra_vars["package_name"]] = \
                    extra_vars["fixed_version"]
                return {"success": True, "dry_run": False,
                        "changed": True}

        return Ansible()


class Settings:
    dry_run = False
    audit_file = "/tmp/patch-pulse-vm-audit.jsonl"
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


@pytest.fixture(scope="module")
def policy():
    return GovernancePolicy.from_file("config/config.yaml")


def vuln(**o):
    d = dict(vulnerability_id="CVE-2026-1", asset="vm-01", environment="dev",
             severity="medium", asset_class="application-server",
             package="openssl", fixed_version="3.0.13")
    d.update(o)
    return Vulnerability(**d)


def build(policy, vm, tmp_path, ansible=None, rollback_dry=True):
    audit = AuditLogger(str(tmp_path / "audit.jsonl"))
    return RemediationOrchestrator(
        Settings(), policy, audit,
        context=RemediationContext(dry_run=False),
        ansible=ansible or vm.ansible(),
        verification=VerificationService(
            probe=PackageVersionProbe(runner=vm.runner)),
        idempotency=PersistentIdempotencyStore(str(tmp_path / "idem.db")),
        rollback_executor=RollbackExecutor(
            runner=vm.runner, dry_run=rollback_dry,
            guard=ExecutionGuard({"dev", "staging"})),
        previous_version="1.1.1")


def test_vm_patch_verify_complete_and_restart_duplicate(policy, tmp_path):
    vm = FakeVM()
    ansible = vm.ansible()
    orch = build(policy, vm, tmp_path, ansible=ansible)
    result = orch.process(vuln())
    assert result["status"] == "COMPLETED" and result["state"] == "COMPLETED"
    assert vm.packages["openssl"] == "3.0.13"  # actually patched on VM
    assert result["verification"]["evidence"]["installed_version"] == "3.0.13"
    assert verify_chain(str(tmp_path / "audit.jsonl"))["valid"]

    # Restart: new orchestrator, same persistent store -> no re-execution.
    orch2 = build(policy, vm, tmp_path, ansible=ansible)
    again = orch2.process(vuln())
    assert again["duplicate"] is True and ansible.calls == 1


def test_vm_verification_failure_rolls_back(policy, tmp_path):
    vm = FakeVM()

    class BrokenAnsible:  # reports success but does not patch the VM
        calls = 0

        def run(self, playbook, inventory, extra_vars):
            self.calls += 1
            vm.packages["openssl"] = "2.0.0"  # partial/wrong version
            return {"success": True, "dry_run": False}

    orch = build(policy, vm, tmp_path, ansible=BrokenAnsible(),
                 rollback_dry=False)
    result = orch.process(vuln())
    assert result["status"] == "VERIFICATION_FAILED"
    assert result["state"] == "ROLLBACK_REQUIRED"
    assert result["rollback_execution"]["executed"] is True
    assert result["rollback_execution"]["success"] is True
    assert vm.packages["openssl"] == "1.1.1"  # restored on the VM
    assert verify_chain(str(tmp_path / "audit.jsonl"))["valid"]


def test_vm_ansible_failure_rollback_preview_only(policy, tmp_path):
    vm = FakeVM()

    class FailingAnsible:
        def run(self, *a):
            return {"success": False, "returncode": 2}

    orch = build(policy, vm, tmp_path, ansible=FailingAnsible())
    result = orch.process(vuln())
    assert result["status"] == "FAILED" and result["rollback_required"]
    assert result["rollback_execution"]["dry_run"] is True
    assert result["rollback_execution"]["executed"] is False
    assert vm.packages["openssl"] == "1.1.1"  # untouched
