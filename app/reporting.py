"""Scan rows, summaries, dry-run plans and JSON/CSV/Markdown export (v2).

Stdlib only. A "row" is one vulnerability enriched with governance tier,
SLA result and the planned (never executed here) remediation action.
"""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import date

from app.llm_risks import tag_vulnerability
from app.sla import calculate_sla

TIER_ACTIONS = {
    1: "Auto-remediate via Ansible (dev/staging only)",
    2: "Create Jira Standard Change, then remediate after approval",
    3: "Manual CAB approval required - no auto-execution",
}

ROW_FIELDS = [
    "vulnerability_id", "asset", "environment", "severity", "tier",
    "package", "fixed_version", "discovered_at", "due_date",
    "days_remaining", "sla_status", "llm_id", "llm_risk", "planned_action",
]


def build_rows(vulnerabilities, policy, as_of: date | None = None) -> list[dict]:
    rows = []
    for vuln in vulnerabilities:
        tier = policy.tier_for(vuln)
        sla = calculate_sla(vuln.severity, vuln.discovered_at, as_of=as_of,
                            config=policy.config)
        rows.append({
            "vulnerability_id": vuln.vulnerability_id,
            "asset": vuln.asset,
            "environment": vuln.environment,
            "severity": vuln.severity,
            "asset_class": vuln.asset_class,
            "tier": tier,
            "package": vuln.package,
            "fixed_version": vuln.fixed_version,
            "description": vuln.description,
            "title": getattr(vuln, "title", ""),
            **tag_vulnerability(vuln),
            **sla.to_dict(),
            "planned_action": TIER_ACTIONS[tier],
        })
    # Most urgent first: overdue / soonest due, then severity order.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: (r["days_remaining"] is None,
                             r["days_remaining"] if r["days_remaining"] is not None else 0,
                             order.get(r["severity"], 9)))
    return rows


def summarize(rows: list[dict]) -> dict:
    return {
        "total": len(rows),
        "by_severity": dict(Counter(r["severity"] for r in rows)),
        "by_tier": {str(k): v for k, v in sorted(Counter(r["tier"] for r in rows).items())},
        "by_environment": dict(Counter(r["environment"] for r in rows)),
        "by_sla_status": dict(Counter(r["sla_status"] for r in rows)),
        "overdue": sum(1 for r in rows if r["sla_status"] == "overdue"),
        "by_llm_risk": dict(sorted(Counter(
            r["llm_id"] for r in rows if r.get("llm_id")).items())),
        "llm_tagged": sum(1 for r in rows if r.get("llm_id")),
    }


def build_plan(rows: list[dict]) -> list[dict]:
    """Dry-run remediation plan: what *would* happen, step by step.
    Nothing is executed, no Jira/Ansible calls are made."""
    plan = []
    for r in rows:
        if r["tier"] == 1:
            steps = [
                f"ansible-playbook -i ansible/inventory/{r['environment']} "
                f"ansible/patch_linux.yml (host={r['asset']}, "
                f"package={r['package']}, version={r['fixed_version']})",
                "Verify package version after patch",
            ]
            gate = "none (Tier 1 auto, allowed environments only)"
        elif r["tier"] == 2:
            steps = [
                f"Create Jira Standard Change: Patch {r['vulnerability_id']} on {r['asset']}",
                "Wait for change approval",
                f"Remediate {r['package']} -> {r['fixed_version']} on {r['asset']}",
                "Verify and close change",
            ]
            gate = "Jira Standard Change approval"
        else:
            steps = [
                "Submit to CAB with risk/rollback plan",
                "Wait for manual CAB approval",
                f"Remediate {r['package']} -> {r['fixed_version']} on {r['asset']} in approved window",
                "Verify and report to CAB",
            ]
            gate = "CAB approval (manual, never auto-executed)"
        plan.append({
            "vulnerability_id": r["vulnerability_id"],
            "asset": r["asset"],
            "severity": r["severity"],
            "tier": r["tier"],
            "due_date": r["due_date"],
            "sla_status": r["sla_status"],
            "llm_id": r.get("llm_id", ""),
            "llm_risk": r.get("llm_risk", ""),
            "gate": gate,
            "steps": steps,
            "dry_run": True,
        })
    return plan


# --- export ---------------------------------------------------------------

def export_json(rows: list[dict], summary: dict | None = None) -> str:
    payload = {"summary": summary or summarize(rows), "vulnerabilities": rows}
    return json.dumps(payload, indent=2) + "\n"


def export_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=ROW_FIELDS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def _md_cell(value) -> str:
    return str("" if value is None else value).replace("|", "\\|")


def export_markdown(rows: list[dict], summary: dict | None = None,
                    title: str = "Patch Pulse Report") -> str:
    summary = summary or summarize(rows)
    lines = [f"# {title}", "",
             f"Total vulnerabilities: **{summary['total']}**  |  "
             f"Overdue: **{summary['overdue']}**", "",
             "| Severity | Count |", "|---|---|"]
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in summary["by_severity"]:
            lines.append(f"| {sev} | {summary['by_severity'][sev]} |")
    lines += ["", "| " + " | ".join(ROW_FIELDS) + " |",
              "|" + "---|" * len(ROW_FIELDS)]
    for r in rows:
        lines.append("| " + " | ".join(_md_cell(r.get(f)) for f in ROW_FIELDS) + " |")
    return "\n".join(lines) + "\n"


EXPORTERS = {"json": export_json, "csv": lambda rows, summary=None: export_csv(rows),
             "markdown": export_markdown}


def render_table(rows: list[dict], color: bool = True) -> str:
    """Plain-text table for the terminal, optional ANSI colour by SLA status."""
    cols = ["vulnerability_id", "asset", "environment", "severity", "tier",
            "package", "fixed_version", "llm_id", "due_date", "days_remaining", "sla_status"]
    headers = ["ID", "ASSET", "ENV", "SEVERITY", "TIER", "PACKAGE", "FIXED",
               "LLM", "DUE", "DAYS LEFT", "SLA"]
    widths = [max(len(h), *(len(str(r.get(c, ""))) for r in rows)) if rows else len(h)
              for h, c in zip(headers, cols)]
    def fmt(values):
        return "  ".join(str(v).ljust(w) for v, w in zip(values, widths)).rstrip()
    colours = {"overdue": "\033[91m", "due-soon": "\033[93m", "ok": "\033[92m"}
    out = [fmt(headers), fmt("-" * w for w in widths)]
    for r in rows:
        line = fmt(r.get(c, "") for c in cols)
        if color and r["sla_status"] in colours:
            line = f"{colours[r['sla_status']]}{line}\033[0m"
        out.append(line)
    return "\n".join(out)
