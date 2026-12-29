"""User-friendly layer tests: banner, demo, HTML, friendly errors, install.

Full power must stay: every v2/v2.1 command and flag still exists.
"""
import os
import stat

import app.main as main_mod
from app.main import build_parser, main, run_menu
from app.reporting import export_html
from app.ui import banner, friendly_error


def test_banner_plain_and_color(monkeypatch):
    plain = banner("2.1.0", color=False)
    assert "Patch Pulse v2.1.0" in plain and "\033[" not in plain
    assert "\033[" in banner("2.1.0", color=True)
    monkeypatch.setenv("NO_COLOR", "1")
    from app.ui import use_color
    assert use_color() is False


def test_html_report_escapes_and_labels():
    rows = [{"vulnerability_id": "<script>x</script>", "asset": "a&b",
             "environment": "dev", "severity": "high", "tier": 2,
             "package": "curl", "fixed_version": "1", "discovered_at": "",
             "due_date": "2026-01-01", "days_remaining": -1,
             "sla_status": "overdue", "llm_id": "LLM01",
             "llm_risk": "Prompt Injection", "planned_action": "fix"}]
    out = export_html(rows)
    assert out.startswith("<!DOCTYPE html>")
    assert "<script>x</script>" not in out and "&lt;script&gt;" in out
    assert "Late (overdue)" in out and "Problems found" in out


def test_demo_runs_safe_and_html(tmp_path, capsys):
    html_file = tmp_path / "demo.html"
    assert main(["demo", "--html", str(html_file)]) == 0
    out = capsys.readouterr().out
    assert "Demo with sample data" in out and "Demo done" in out
    assert "CVE-2026-0002" in out and "LLM01" in out
    assert "Patch Pulse Report" in html_file.read_text()


def test_report_html_and_all_html(tmp_path):
    f = tmp_path / "r.html"
    assert main(["report", "--input", "examples/vulnerabilities.json",
                 "--format", "html", "--output", str(f)]) == 0
    assert "<table>" in f.read_text()
    assert main(["all", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29", "--format", "html",
                 "--output", str(f)]) == 2  # overdue, power kept
    assert main(["llm", "list", "--format", "html"]) == 0


def test_friendly_errors_with_fix_hints(capsys):
    assert main(["scan", "--input", "nope.json"]) == 1
    err = capsys.readouterr().err
    assert "File not found" in err and "Fix:" in err and "demo" in err
    assert "Fix:" in friendly_error(ValueError("bad date 2026-13-99"))
    assert "not valid JSON" in friendly_error(
        __import__("json").JSONDecodeError("x", "doc", 0))


def test_menu_demo_option(monkeypatch):
    seen = []
    monkeypatch.setattr(main_mod, "cmd_demo", lambda args: seen.append(1) or 0)
    answers = iter(["8", "0"])
    assert run_menu(lambda prompt="": next(answers)) == 0
    assert seen == [1]


def test_install_sh_one_command():
    text = open("install.sh").read()
    assert os.access("install.sh", os.X_OK)
    assert stat.S_IXUSR & os.stat("install.sh").st_mode
    for needle in ("python3 -m venv .venv", "pip install -r requirements.txt",
                   "Linux-only", "python -m app.main demo"):
        assert needle in text


def test_full_power_commands_and_flags_kept():
    help_text = build_parser().format_help()
    for cmd in ("menu", "all", "scan", "report", "sla", "plan", "validate",
                "remediate", "llm", "check", "demo"):
        assert cmd in help_text
    # Advanced flags still parse (governance / live check untouched).
    args = build_parser().parse_args(
        ["remediate", "--input", "x.json", "--dry-run",
         "--jira-approved", "SEC-1", "--cab-approved", "CAB-1",
         "--actor", "rtx"])
    assert args.jira_approved == "SEC-1" and args.cab_approved == "CAB-1"
    args = build_parser().parse_args(
        ["check", "example.com", "--i-own-this", "--ports",
         "--timeout", "3", "--format", "json"])
    assert args.ports and args.i_own_this
    args = build_parser().parse_args(
        ["scan", "--input", "x.json", "--severity", "high", "--tier", "2",
         "--llm", "LLM01", "--format", "html"])
    assert args.llm == "LLM01" and args.format == "html"
