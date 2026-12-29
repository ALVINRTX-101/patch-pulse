"""v2.1 hardening tests: Jira verification, package probe, persistent
idempotency, rollback executor, SSRF, audit integrity."""
import json
import threading

import pytest

from app.audit.logger import AuditLogger, verify_chain
from app.execution_guard import ExecutionGuard
from app.governance.decision import (AUTHORIZED, DENIED, RemediationContext,
                                     authorize_remediation)
from app.governance.policy import GovernancePolicy
from app.idempotency import PersistentIdempotencyStore, make_idempotency_key
from app.live_check import SsrfBlockedError, check_target, classify_ip
from app.models import Vulnerability
from app.remediation.jira import JiraClient, validate_issue_key
from app.remediation.orchestrator import RemediationOrchestrator
from app.rollback import RollbackExecutor, build_rollback_plan, rollback_command
from app.verification import PackageVersionProbe, VerificationService, compare_versions


def make(**o):
    d = dict(vulnerability_id="CVE-1", asset="host1", environment="dev",
             severity="medium", asset_class="application-server",
             package="openssl", fixed_version="3.0.13")
    d.update(o)
    return Vulnerability(**d)


class Settings:
    dry_run = False
    audit_file = "/tmp/patch-pulse-hardening-audit.jsonl"
    allowed_environments = frozenset({"dev", "staging"})
    allow_production = False
    ansible_timeout = 30
    retry_attempts = 1
    retry_backoff = 1
    jira_base_url = "https://jira.example.com"
    jira_api_token = "tok"
    jira_user_email = "a@b.c"
    jira_project_key = "SEC"
    jira_change_issue_type = "Change"
    jira_verify_status_names = frozenset({"Approved"})


class Audit:
    def __init__(self):
        self.events = []

    def event(self, action, **kw):
        self.events.append((action, kw))
        return {"action": action, **kw}


@pytest.fixture(scope="module")
def policy():
    return GovernancePolicy.from_file("config/config.yaml")


# --- 1. Jira approval verification ---
class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"{self.status_code} Client Error")

    def json(self):
        return self._payload


def jira_client(payload, status=200):
    session = type("S", (), {
        "get": lambda self, *a, **k: FakeResponse(payload, status),
        "post": lambda self, *a, **k: FakeResponse({}, 201)})()
    return JiraClient("https://jira.example.com", "tok", "a@b.c", "SEC",
                      "Change", session=session)


def issue(status="Approved", summary="Patch CVE-1 on host1"):
    return {"key": "SEC-9", "fields": {"status": {"name": status},
            "issuetype": {"name": "Change"}, "summary": summary,
            "description": "openssl", "labels": []}}


def test_jira_fake_and_unapproved_rejected():
    vuln = make(severity="high", environment="staging")
    assert validate_issue_key("not-a-key", "SEC")
    assert validate_issue_key("OPS-9", "SEC")  # wrong project
    assert jira_client(issue()).verify_approval("SEC-9", vuln).approved
    assert not jira_client(issue("Open")).verify_approval("SEC-9", vuln).approved
    assert not jira_client(issue("Rejected")).verify_approval("SEC-9", vuln).approved
    assert not jira_client({}, 404).verify_approval("SEC-9", vuln).approved
    # Approved but for a different change: cannot reuse.
    other = issue(summary="Patch CVE-OTHER on otherhost")
    other["fields"]["description"] = "curl"
    assert not jira_client(other).verify_approval("SEC-9", vuln).approved
    # Missing config fails closed.
    bare = JiraClient(None, None, None, "SEC", "Change")
    assert not bare.verify_approval("SEC-9", vuln).approved


def test_governance_denies_fake_or_unapproved_jira(policy):
    vuln = make(severity="high", environment="staging")
    ctx = RemediationContext(dry_run=False, jira_approval_ref="FAKE")
    assert authorize_remediation(policy, vuln, Settings(), ctx).status == DENIED
    ctx = RemediationContext(dry_run=False, jira_approval_ref="SEC-9")
    d = authorize_remediation(
        policy, vuln, Settings(), ctx,
        jira_verifier=lambda ref, v: jira_client(issue("Open")).verify_approval(ref, v))
    assert d.status == DENIED and "not an approved status" in d.reasons[0]
    d = authorize_remediation(
        policy, vuln, Settings(), ctx,
        jira_verifier=lambda ref, v: jira_client(issue()).verify_approval(ref, v))
    assert d.status == AUTHORIZED
    assert d.approval_verification["approved"] is True


# --- 2. Real patch verification ---
def test_package_probe_dpkg_rpm_and_versions():
    assert compare_versions("3.0.13-0ubuntu3", "3.0.13") == 1  # revision > none
    assert compare_versions("1.1.1", "3.0.13") == -1
    assert compare_versions("3.0.14", "3.0.13") == 1
    probe = PackageVersionProbe(runner=lambda argv: (0, "3.0.13-1\n", ""))
    out = probe(make(), {"success": True})
    assert out["passed"] and out["evidence"]["installed_version"] == "3.0.13-1"
    old = PackageVersionProbe(runner=lambda argv: (0, "1.1.1\n", ""))
    assert not old(make(), {"success": True})["passed"]
    missing = PackageVersionProbe(runner=lambda argv: (1, "", "no package"))
    assert not missing(make(), {"success": True})["passed"]
    rpm = PackageVersionProbe(
        runner=lambda argv: (0, "3.0.13-2.el9\n", "") if argv[0] == "rpm"
        else (1, "", ""))
    out = rpm(make(), {"success": True})
    assert out["passed"] and out["evidence"]["package_manager"] == "rpm"
    # Unsafe package name never reaches a command.
    calls = []
    evil = PackageVersionProbe(runner=lambda argv: calls.append(argv) or (0, "9", ""))
    assert not evil(make(package="openssl;id"), {"success": True})["passed"]
    assert calls == []


# --- 3. Persistent idempotency ---
def test_persistent_idempotency_survives_restart(tmp_path):
    path = str(tmp_path / "idem.sqlite3")
    key = make_idempotency_key(make())
    store = PersistentIdempotencyStore(path)
    assert store.claim(key) and not store.claim(key)  # concurrent duplicate
    assert store.put(key, {"success": True, "status": "COMPLETED"})
    store.close()
    reopened = PersistentIdempotencyStore(path)  # simulated restart
    assert reopened.get(key)["status"] == "COMPLETED"
    assert not reopened.claim(key)
    assert not reopened.put(key, {"success": False})  # first result wins
    reopened.close()


def test_persistent_claim_release_allows_later_run(tmp_path):
    store = PersistentIdempotencyStore(str(tmp_path / "i.db"))
    assert store.claim("k1")
    store.release("k1")  # dry-run/awaiting outcome
    assert store.claim("k1")
    store.close()


# --- 4. Rollback implementation ---
def test_rollback_dry_run_guard_and_execution():
    vuln = make()
    plan = build_rollback_plan(vuln, previous_version="1.1.1")
    calls = []
    dry = RollbackExecutor(runner=lambda argv: calls.append(argv) or (0, "", ""),
                           dry_run=True, guard=ExecutionGuard({"dev"}))
    out = dry.execute(vuln, plan=plan)
    assert out["success"] and out["executed"] is False and calls == []
    assert out["command"][:2] == ["apt-get", "install"]
    assert "openssl=1.1.1" in out["command"]
    real = RollbackExecutor(runner=lambda argv: calls.append(argv) or (0, "ok", ""),
                            dry_run=False, guard=ExecutionGuard({"dev"}))
    out = real.execute(vuln, plan=plan)
    assert out["success"] and out["executed"] and len(calls) == 1
    # No captured previous version: refuse to guess.
    out = real.execute(vuln)
    assert not out["success"] and "refusing to guess" in out["error"]
    # Guard blocks real rollback outside allowlist.
    blocked = RollbackExecutor(dry_run=False, guard=ExecutionGuard({"staging"}))
    out = blocked.execute(vuln, plan=plan)
    assert not out["success"] and "execution guard" in out["error"]
    assert rollback_command("openssl", "1.1.1", "dnf")[0] == "dnf"
    with pytest.raises(ValueError):
        rollback_command("openssl;id", "1.1.1")


# --- 5. SSRF protection ---
def _no_fetch(url, timeout):
    raise AssertionError("SSRF: request must not be sent")


def test_ssrf_blocks_private_metadata_and_dns():
    assert classify_ip("169.254.169.254")
    assert classify_ip("10.0.0.5") and classify_ip("::1")
    assert classify_ip("::ffff:127.0.0.1")
    assert classify_ip("93.184.216.34") is None
    for target in ["http://127.0.0.1:8000", "http://169.254.169.254/latest",
                   "http://10.0.0.5", "http://[::1]/", "http://localhost:8000"]:
        with pytest.raises(SsrfBlockedError):
            check_target(target, http_get=_no_fetch)
    # Public name resolving to private IP (DNS rebinding shape).
    with pytest.raises(SsrfBlockedError):
        check_target("https://evil.example.com",
                     resolve=lambda h: ["192.168.1.1"], http_get=_no_fetch)
    # Explicit opt-in allows own LAN target.
    result = check_target(
        "http://127.0.0.1:8000", allow_private=True,
        http_get=lambda u, t: {"status": 200, "final_url": u,
                               "headers": {}, "body_preview": ""})
    assert result.http["status"] == 200


def test_ssrf_redirect_to_private_flagged():
    def redirecting(url, timeout):
        return {"status": 200, "final_url": "http://169.254.169.254/",
                "headers": {}, "body_preview": ""}
    result = check_target("https://example.com",
                          resolve=lambda h: ["93.184.216.34"],
                          http_get=redirecting,
                          tls_get=lambda h, p, t: {"protocol": "TLSv1.3"})
    assert any(f.check_id == "ssrf-redirect" and f.severity == "critical"
               for f in result.findings)


# --- 6. Audit integrity ---
def test_audit_deletion_truncation_and_concurrent_writers(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLogger(path)
    for i in range(3):
        log.event("e", n=i)
    head = json.loads(open(path).readlines()[-1])["hash"]
    assert verify_chain(path, expected_events=3, expected_head=head)["valid"]
    lines = open(path).readlines()
    (tmp_path / "audit.jsonl").write_text(lines[0] + lines[2])  # deletion
    assert not verify_chain(path)["valid"]
    (tmp_path / "audit.jsonl").write_text("".join(lines[:2]))  # truncation
    assert verify_chain(path)["valid"]  # chain itself intact...
    assert not verify_chain(path, expected_events=3)["valid"]  # ...but detected
    assert not verify_chain(path, expected_head=head)["valid"]

    # Concurrent writers (separate logger instances) keep one valid chain.
    path2 = str(tmp_path / "concurrent.jsonl")

    def write(n):
        logger = AuditLogger(path2)
        for i in range(10):
            logger.event("w", writer=n, i=i)

    threads = [threading.Thread(target=write, args=(n,)) for n in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    result = verify_chain(path2, expected_events=40)
    assert result["valid"], result
    seqs = [json.loads(l)["seq"] for l in open(path2)]
    assert seqs == list(range(1, 41))


# --- orchestrator wiring: unverified Tier 2 never executes ---
def test_orchestrator_rejects_unapproved_jira(policy):
    class FakeAnsible:
        calls = 0

        def run(self, *a):
            self.calls += 1
            return {"success": True}

    ansible = FakeAnsible()
    orch = RemediationOrchestrator(
        Settings(), policy, Audit(),
        context=RemediationContext(dry_run=False, jira_approval_ref="SEC-9"),
        ansible=ansible, jira_client=jira_client(issue("Open")))
    result = orch.process(make(severity="high", environment="staging"))
    assert result["status"] == "DENIED" and ansible.calls == 0
