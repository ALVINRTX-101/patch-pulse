import json
from datetime import date

import pytest

from app.governance.policy import GovernancePolicy
from app.main import load_vulnerabilities, main
from app.reporting import build_plan, build_rows, export_csv, export_json, export_markdown
from app.sla import calculate_sla, sla_days_for
from app.validation import validate_config, validate_vulnerabilities

AS_OF = date(2026, 12, 29)


def rows():
    policy = GovernancePolicy.from_file("config/config.yaml")
    return build_rows(load_vulnerabilities("examples/vulnerabilities.json"),
                      policy, as_of=AS_OF)


def test_sla_defaults_and_override():
    assert sla_days_for("critical") == 7
    assert sla_days_for("high", {"sla": {"high": 30}}) == 30
    with pytest.raises(ValueError):
        sla_days_for("banana")


def test_sla_overdue_due_soon_ok_unknown():
    assert calculate_sla("high", "2026-12-10", as_of=AS_OF).status == "overdue"
    assert calculate_sla("critical", "2026-12-25", as_of=AS_OF).status == "due-soon"
    assert calculate_sla("medium", "2026-12-20", as_of=AS_OF).status == "ok"
    unknown = calculate_sla("low", None, as_of=AS_OF)
    assert unknown.status == "unknown" and unknown.due_date.isoformat() == "2027-03-29"


def test_rows_tiers_and_sorting():
    r = rows()
    assert [x["tier"] for x in r] == [2, 3, 1]  # most urgent first
    assert r[0]["sla_status"] == "overdue" and r[0]["days_remaining"] == -5


def test_exports():
    r = rows()
    payload = json.loads(export_json(r))
    assert payload["summary"]["total"] == 3 and payload["summary"]["overdue"] == 1
    csv_text = export_csv(r)
    assert csv_text.splitlines()[0].startswith("vulnerability_id,asset")
    assert "CVE-2026-0002" in csv_text
    md = export_markdown(r)
    assert md.startswith("# Patch Pulse Report") and "| critical | 1 |" in md


def test_plan_is_dry_run_with_gates():
    plan = build_plan(rows())
    assert all(p["dry_run"] for p in plan)
    gates = {p["tier"]: p["gate"] for p in plan}
    assert "Jira" in gates[2] and "CAB" in gates[3]


def test_validation():
    assert validate_config(GovernancePolicy.from_file("config/config.yaml").config) == []
    assert validate_config({}) != []
    assert validate_config({"governance": {}, "sla": {"high": -1}}) != []
    assert validate_vulnerabilities([{"asset": "x"}]) != []
    assert validate_vulnerabilities("nope") != []
    dup = [{"vulnerability_id": "CVE-1", "asset": "a", "environment": "dev",
            "severity": "low", "asset_class": "s", "package": "p",
            "fixed_version": "1"}] * 2
    assert any("duplicate" in e for e in validate_vulnerabilities(dup))


def test_cli_scan_report_plan_validate(capsys, tmp_path):
    assert main(["scan", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29", "--no-color"]) == 0
    assert "CVE-2026-0002" in capsys.readouterr().out

    out = tmp_path / "report.md"
    assert main(["report", "--input", "examples/vulnerabilities.json",
                 "--format", "markdown", "--output", str(out),
                 "--as-of", "2026-12-29"]) == 0
    assert "Patch Pulse Report" in out.read_text()

    assert main(["plan", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29"]) == 0
    assert "DRY-RUN" in capsys.readouterr().out

    assert main(["validate", "--input", "examples/vulnerabilities.json"]) == 0
    # sla exits 2 when something is overdue (CI-friendly)
    assert main(["sla", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29", "--no-color"]) == 2
