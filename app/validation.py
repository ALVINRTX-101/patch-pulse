"""Config + input validation (Patch Pulse v2). Returns lists of problems
instead of crashing with a KeyError deep inside the policy engine."""
from __future__ import annotations

from app.llm_risks import normalize_llm_id
from app.sla import SEVERITIES, parse_date

REQUIRED_VULN_FIELDS = [
    "vulnerability_id", "asset", "environment", "severity",
    "asset_class", "package", "fixed_version",
]


def validate_config(config: dict) -> list[str]:
    """Return a list of error strings; empty list means valid."""
    errors: list[str] = []
    if not isinstance(config, dict) or not config:
        return ["config is empty or not a mapping"]

    gov = config.get("governance")
    if not isinstance(gov, dict):
        errors.append("missing 'governance' section")
        gov = {}
    for tier in ("tier1", "tier2", "tier3"):
        if not isinstance(gov.get(tier), dict):
            errors.append(f"missing 'governance.{tier}' section")
    tier1_envs = (gov.get("tier1") or {}).get("environments")
    if not isinstance(tier1_envs, list) or not tier1_envs:
        errors.append("governance.tier1.environments must be a non-empty list")
    tier3_classes = (gov.get("tier3") or {}).get("critical_asset_classes")
    if not isinstance(tier3_classes, list) or not tier3_classes:
        errors.append("governance.tier3.critical_asset_classes must be a non-empty list")

    sla = config.get("sla")
    if sla is not None:
        if not isinstance(sla, dict):
            errors.append("'sla' section must be a mapping of severity -> days")
        else:
            for severity, days in sla.items():
                if str(severity).lower() not in SEVERITIES:
                    errors.append(f"sla: unknown severity {severity!r}")
                elif not isinstance(days, int) or isinstance(days, bool) or days <= 0:
                    errors.append(f"sla.{severity} must be a positive integer (days)")

    remediation = config.get("remediation") or {}
    timeout = remediation.get("verification_timeout_seconds")
    if timeout is not None and (not isinstance(timeout, (int, float)) or timeout <= 0):
        errors.append("remediation.verification_timeout_seconds must be positive")
    return errors


def validate_vulnerabilities(data) -> list[str]:
    """Validate raw parsed JSON input. Empty list means valid."""
    if not isinstance(data, list):
        return ["input JSON must be an array of vulnerabilities"]
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for i, item in enumerate(data):
        label = f"item {i}"
        if not isinstance(item, dict):
            errors.append(f"{label}: not an object")
            continue
        if item.get("vulnerability_id"):
            label = f"item {i} ({item['vulnerability_id']})"
        missing = [k for k in REQUIRED_VULN_FIELDS if not item.get(k)]
        if missing:
            errors.append(f"{label}: missing fields: {', '.join(missing)}")
        severity = str(item.get("severity", "")).lower()
        if severity and severity not in SEVERITIES:
            errors.append(f"{label}: unknown severity {severity!r} "
                          f"(expected one of {', '.join(SEVERITIES)})")
        if item.get("discovered_at"):
            try:
                parse_date(str(item["discovered_at"]))
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
        if item.get("llm_id") and not normalize_llm_id(item["llm_id"]):
            errors.append(f"{label}: unknown llm_id {item['llm_id']!r} "
                          "(expected LLM01-LLM10)")
        key = (str(item.get("vulnerability_id", "")), str(item.get("asset", "")))
        if all(key):
            if key in seen:
                errors.append(f"{label}: duplicate vulnerability_id+asset {key}")
            seen.add(key)
    return errors
