"""All-in-one menu dispatch + `all` command tests."""
import json

import app.main as main_mod
from app.main import MENU_TEXT, main, run_menu


def feed(answers):
    """input_fn returning queued answers; EOF when exhausted."""
    queue = list(answers)

    def _input(prompt=""):
        if not queue:
            raise EOFError
        return queue.pop(0)

    return _input


def test_menu_text_lists_all_options():
    for label in ("1  Check a website / IP", "2  See problems in a file",
                  "3  What is late?", "4  Make a report", "5  AI risks",
                  "6  Fix plan", "7  Check my files are OK",
                  "8  Try the demo", "0  Exit"):
        assert label in MENU_TEXT


def test_menu_exit_and_eof_and_invalid(capsys):
    assert run_menu(feed(["0"])) == 0
    assert run_menu(feed([])) == 0  # EOF exits cleanly
    assert run_menu(feed(["9", "x", "0"])) == 0
    assert "Unknown choice" in capsys.readouterr().out


def test_menu_dispatches_every_option(monkeypatch):
    calls = []

    def recorder(name):
        def _cmd(args):
            calls.append((name, args))
            return 0
        return _cmd

    for name in ("cmd_check", "cmd_scan", "cmd_sla", "cmd_report",
                 "cmd_llm", "cmd_plan", "cmd_validate"):
        monkeypatch.setattr(main_mod, name, recorder(name))

    answers = [
        "1", "example.com", "y", "n",          # live check, own, no ports
        "2", "",                               # scan, default file
        "3", "examples/vulnerabilities.json",  # sla
        "4", "", "csv", "",                    # report csv to stdout
        "5", "show LLM01",                     # OWASP show
        "5", "list",                           # OWASP list
        "5", "check prompt injection",         # OWASP check text
        "6", "",                               # plan, default file
        "7", "",                               # validate, default file
        "0",
    ]
    assert run_menu(feed(answers)) == 0
    assert [name for name, _ in calls] == [
        "cmd_check", "cmd_scan", "cmd_sla", "cmd_report",
        "cmd_llm", "cmd_llm", "cmd_llm", "cmd_plan", "cmd_validate"]

    check_args = calls[0][1]
    assert check_args.target == "example.com"
    assert check_args.i_own_this is True and check_args.ports is False
    assert calls[1][1].input == "examples/vulnerabilities.json"
    assert calls[3][1].format == "csv" and calls[3][1].output is None
    assert calls[4][1].llm_command == "show" and calls[4][1].llm_id == "LLM01"
    assert calls[5][1].llm_command == "list"
    assert calls[6][1].llm_command == "check"
    assert calls[6][1].text == "prompt injection"
    assert calls[7][1].format == "text"


def test_menu_live_check_without_authorisation(monkeypatch):
    seen = {}
    monkeypatch.setattr(main_mod, "cmd_check",
                        lambda args: seen.update(vars(args)) or 1)
    assert run_menu(feed(["1", "192.168.1.10", "n", "y", "0"])) == 0
    # Menu passes the refusal through; cmd_check itself refuses to run.
    assert seen["i_own_this"] is False and seen["ports"] is True


def test_menu_survives_action_error(monkeypatch, capsys):
    def boom(args):
        raise ValueError("bad file")

    monkeypatch.setattr(main_mod, "cmd_scan", boom)
    assert run_menu(feed(["2", "nope.json", "0"])) == 0
    assert "bad file" in capsys.readouterr().err  # friendly error keeps detail


def test_no_args_opens_menu(monkeypatch):
    monkeypatch.setattr(main_mod, "run_menu", lambda: 0)
    assert main([]) == 0
    assert main(["--allow-non-linux"]) == 0
    assert main(["menu"]) == 0


def test_all_table_summary_exit_2_when_overdue(capsys):
    code = main(["all", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29", "--no-color"])
    out = capsys.readouterr().out
    assert code == 2  # CVE-2026-0002 overdue, same convention as `sla`
    for section in ("=== Scan ===", "=== SLA ===", "=== OWASP LLM ===",
                    "=== Plan (dry-run"):
        assert section in out
    assert "CVE-2026-0002" in out and "OVERDUE" in out
    assert "No OWASP LLM risks tagged" in out
    assert "Jira" in out and "CAB" in out  # plan gates included


def test_all_json_with_llm_tags(capsys):
    code = main(["all", "--input", "examples/llm-vulnerabilities.json",
                 "--as-of", "2027-01-10", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2  # both examples overdue by 2027-01-10
    assert payload["summary"]["total"] == 2
    assert payload["llm"]["tagged"] == 2
    assert payload["llm"]["by_llm_risk"] == {"LLM01": 1, "LLM03": 1}
    assert len(payload["scan"]) == 2 and len(payload["plan"]) == 2
    assert payload["dry_run"] is True
    assert payload["sla"]["overdue"] >= 1


def test_all_markdown_to_file(tmp_path):
    out = tmp_path / "all.md"
    code = main(["all", "--input", "examples/vulnerabilities.json",
                 "--as-of", "2026-12-29", "--format", "markdown",
                 "--output", str(out)])
    text = out.read_text()
    assert code == 2
    assert "## SLA" in text and "## OWASP LLM" in text
    assert "## Plan (dry-run)" in text
