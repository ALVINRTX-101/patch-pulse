"""Jira client + approval verification (v2.1 hardening).

Creating a ticket is not approval. ``verify_approval`` rejects fake or
unapproved change IDs: the reference must match ``PROJECT-123`` format
(and the configured project), the issue must exist via the Jira API,
its status must be an approved status, and it must be bound to this
remediation (summary/description/labels mention the vulnerability or
asset+package). Any API/config/network failure fails closed.
The HTTP session is injectable (``session=`` with get/post) for tests.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import requests

ISSUE_KEY_RE = re.compile(r"^([A-Z][A-Z0-9]+)-(\d+)$")
DEFAULT_APPROVED_STATUSES = frozenset({"Approved"})


@dataclass(frozen=True)
class ApprovalVerification:
    approved: bool
    ref: str
    status: str | None = None
    reasons: tuple[str, ...] = ()
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"approved": self.approved, "ref": self.ref,
                "status": self.status, "reasons": list(self.reasons),
                "evidence": dict(self.evidence)}


def validate_issue_key(ref, project_key: str | None = None) -> str | None:
    """Return an error string if ref is not a plausible issue key."""
    if not ref or not isinstance(ref, str):
        return "missing Jira approval reference"
    match = ISSUE_KEY_RE.match(ref.strip())
    if not match:
        return (f"invalid Jira change ID {ref!r}: expected format "
                "PROJECT-123 (e.g. SEC-123)")
    if project_key and match.group(1) != str(project_key).upper():
        return (f"Jira change ID {ref!r} is not in configured project "
                f"{project_key!r}")
    return None


def verify_issue_payload(ref, payload, vuln=None, *,
                         approved_statuses=DEFAULT_APPROVED_STATUSES,
                         issue_type: str | None = None) -> ApprovalVerification:
    """Pure check of a fetched Jira issue payload (mockable/testable)."""
    if not isinstance(payload, dict) or not payload:
        return ApprovalVerification(False, ref, reasons=(
            f"Jira issue {ref} not found (fake or deleted change ID)",))
    if payload.get("key") and payload["key"] != ref:
        return ApprovalVerification(False, ref, reasons=(
            f"Jira returned {payload['key']!r}, not {ref!r}",))
    fields = payload.get("fields") or {}
    status = ((fields.get("status") or {}).get("name") or "").strip()
    approved = {s.lower() for s in approved_statuses}
    if status.lower() not in approved:
        return ApprovalVerification(False, ref, status=status or None, reasons=(
            f"Jira change {ref} status is {status or 'unknown'!r}, not an "
            f"approved status {sorted(approved_statuses)}; unapproved "
            "changes cannot authorise remediation",),
            evidence={"status": status})
    if issue_type:
        actual_type = ((fields.get("issuetype") or {}).get("name") or "")
        if actual_type and actual_type.lower() != issue_type.lower():
            return ApprovalVerification(False, ref, status=status, reasons=(
                f"Jira issue {ref} type is {actual_type!r}, not "
                f"{issue_type!r}",), evidence={"status": status})
    if vuln is not None:
        haystack = " ".join(str(fields.get(k) or "") for k in
                            ("summary", "description"))
        haystack += " " + " ".join(fields.get("labels") or [])
        bound = (vuln.vulnerability_id in haystack
                 or (vuln.asset in haystack and vuln.package in haystack))
        if not bound:
            return ApprovalVerification(False, ref, status=status, reasons=(
                f"Jira change {ref} is approved but not bound to "
                f"{vuln.vulnerability_id} / {vuln.asset} / {vuln.package}; "
                "an approval for another change cannot be reused",),
                evidence={"status": status})
    return ApprovalVerification(
        True, ref, status=status,
        reasons=(f"Jira change {ref} verified approved (status {status!r})",),
        evidence={"status": status, "key": payload.get("key", ref)})


class JiraClient:
    def __init__(self, base_url, token, email, project_key, issue_type,
                 timeout=30, session=None,
                 approved_statuses=DEFAULT_APPROVED_STATUSES):
        self.base_url = (base_url or "").rstrip("/")
        self.token = token
        self.email = email
        self.project_key = project_key
        self.issue_type = issue_type
        self.timeout = timeout
        self.session = session or requests
        self.approved_statuses = frozenset(approved_statuses)

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.token and self.email)

    def _require_config(self):
        if not self.configured:
            raise RuntimeError("Jira configuration is incomplete: set JIRA_BASE_URL, "
                               "JIRA_API_TOKEN and JIRA_USER_EMAIL")

    def create_standard_change(self, vuln, idempotency_key: str | None = None) -> dict:
        self._require_config()
        url = f"{self.base_url}/rest/api/2/issue"
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": f"Patch {vuln.vulnerability_id} on {vuln.asset}",
                "description": (
                    f"Vulnerability: {vuln.vulnerability_id}\n"
                    f"Asset: {vuln.asset}\nPackage: {vuln.package}\n"
                    f"Target version: {vuln.fixed_version}\nSeverity: {vuln.severity}"
                ),
                "issuetype": {"name": self.issue_type},
                **({"labels": [f"patch-pulse-{idempotency_key}"]}
                   if idempotency_key else {}),
            }
        }
        response = self.session.post(
            url, json=payload, auth=(self.email, self.token),
            timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def get_issue(self, issue_key: str) -> dict:
        self._require_config()
        error = validate_issue_key(issue_key, self.project_key)
        if error:
            raise ValueError(error)
        response = self.session.get(
            f"{self.base_url}/rest/api/2/issue/{issue_key}",
            auth=(self.email, self.token), timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def verify_approval(self, ref, vuln=None) -> ApprovalVerification:
        """Fail-closed approval check; never raises for a bad ref."""
        ref = (ref or "").strip() if isinstance(ref, str) else ref
        error = validate_issue_key(ref, self.project_key)
        if error:
            return ApprovalVerification(False, str(ref or ""), reasons=(error,))
        if not self.configured:
            return ApprovalVerification(False, ref, reasons=(
                "cannot verify Jira approval: Jira configuration is "
                "incomplete (set JIRA_BASE_URL, JIRA_API_TOKEN, "
                "JIRA_USER_EMAIL); failing closed",))
        try:
            payload = self.get_issue(ref)
        except Exception as exc:  # 404 fake ID, auth, network: fail closed
            return ApprovalVerification(False, ref, reasons=(
                f"cannot verify Jira change {ref}: {type(exc).__name__}: "
                f"{exc}; failing closed",))
        return verify_issue_payload(
            ref, payload, vuln,
            approved_statuses=self.approved_statuses,
            issue_type=self.issue_type)
