"""Patch Pulse CLI v2.1 (Linux-only, all-in-one).

Run with no arguments for the interactive terminal menu.

Commands:
  menu      interactive menu (same as running with no arguments)
  all       scan + SLA + OWASP LLM + dry-run plan summary in one run
  scan      classify + SLA table/summary (filters, table/json/csv/markdown)
  report    export a report file (json/csv/markdown)
  sla       SLA due dates, most urgent first (exit 2 if any overdue)
  plan      dry-run remediation plan - never executes anything
  validate  validate config (and optionally an input file)
  remediate original governed remediation flow (dry-run by default)
  llm       OWASP LLM Top 10: list / show LLM01 / check text or --input file
  check     safe live web/IP check (DNS/headers/TLS/files, --ports optional;
            requires --i-own-this, SSRF-blocked private targets need
            --allow-private; exit 2 if medium+ findings)
  demo      try sample data safely (no network, changes nothing)
"""
import argparse
import dataclasses
import json
import sys
from datetime import date
from pathlib import Path

import yaml

from app.audit.logger import AuditLogger
from app.config import Settings
from app.governance.policy import GovernancePolicy
from app.linux_only import UnsupportedPlatformError, ensure_linux
from app.live_check import (check_target, exit_code_for, render_check_json,
                            render_check_markdown, render_check_table)
from app.llm_risks import get_risk, list_risks, normalize_llm_id, tag_text, tag_vulnerability
from app.models import Vulnerability
from app.remediation.orchestrator import RemediationOrchestrator
from app.reporting import EXPORTERS, build_plan, build_rows, render_table, summarize
from app.sla import parse_date
from app.ui import banner, friendly_error, use_color
from app.validation import validate_config, validate_vulnerabilities

VERSION = "2.1.0"


def load_vulnerabilities(path: str) -> list[Vulnerability]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    errors = validate_vulnerabilities(data)
    if errors:
        raise ValueError("Invalid input: " + "; ".join(errors))
    return [Vulnerability.from_dict(item) for item in data]


def _add_linux_flag(parser):
    parser.add_argument(
        "--allow-non-linux", action="store_true", default=argparse.SUPPRESS,
        help="Bypass the Linux-only check (tests/development only, unsupported)")


def _add_common(parser):
    parser.add_argument("--input", required=True, help="Vulnerability JSON file")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--as-of", default=None,
                        help="Calculate SLA as of this date (YYYY-MM-DD, default today)")


def _rows(args):
    policy = GovernancePolicy.from_file(args.config)
    vulns = load_vulnerabilities(args.input)
    as_of = parse_date(args.as_of) if getattr(args, "as_of", None) else date.today()
    return build_rows(vulns, policy, as_of=as_of)


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"Wrote {output}")
    else:
        print(text, end="" if text.endswith("\n") else "\n")


def cmd_scan(args) -> int:
    rows = _rows(args)
    if args.severity:
        rows = [r for r in rows if r["severity"] == args.severity.lower()]
    if args.environment:
        rows = [r for r in rows if r["environment"] == args.environment.lower()]
    if args.tier:
        rows = [r for r in rows if r["tier"] == args.tier]
    if getattr(args, "llm", None):
        rows = [r for r in rows if normalize_llm_id(args.llm) in r.get("llm_tags", [])]
    if getattr(args, "llm_only", False):
        rows = [r for r in rows if r.get("llm_id")]
    summary = summarize(rows)
    if args.format == "table":
        print(render_table(rows, color=not args.no_color))
        print(f"\nTotal: {summary['total']}  Overdue: {summary['overdue']}  "
              f"By severity: {summary['by_severity']}  By tier: {summary['by_tier']}  "
              f"LLM-tagged: {summary['llm_tagged']} {summary['by_llm_risk']}")
    else:
        _emit(EXPORTERS[args.format](rows, summary), args.output)
    return 0


def cmd_report(args) -> int:
    rows = _rows(args)
    _emit(EXPORTERS[args.format](rows, summarize(rows)), args.output)
    return 0


def cmd_sla(args) -> int:
    rows = _rows(args)
    if args.overdue_only:
        rows = [r for r in rows if r["sla_status"] == "overdue"]
    if args.format == "table":
        print(render_table(rows, color=not args.no_color))
        overdue = sum(1 for r in rows if r["sla_status"] == "overdue")
        print(f"\n{len(rows)} shown, {overdue} overdue. "
              "SLA days: critical 7, high 14, medium 30, low 90, info 180 "
              "(configurable in config.yaml `sla:`).")
    else:
        _emit(EXPORTERS[args.format](rows, summarize(rows)), args.output)
    return 2 if any(r["sla_status"] == "overdue" for r in rows) else 0


def cmd_plan(args) -> int:
    """Dry-run only: prints what would happen. Executes nothing."""
    plan = build_plan(_rows(args))
    if args.format == "json":
        _emit(json.dumps({"dry_run": True, "plan": plan}, indent=2) + "\n", args.output)
    else:
        lines = ["DRY-RUN remediation plan - nothing will be executed.", ""]
        for item in plan:
            lines.append(f"[{item['vulnerability_id']}] {item['asset']} "
                         f"({item['severity']}, Tier {item['tier']}, "
                         f"due {item['due_date']}, {item['sla_status']})")
            lines.append(f"  Gate: {item['gate']}")
            lines += [f"  {i}. {step}" for i, step in enumerate(item["steps"], 1)]
            lines.append("")
        _emit("\n".join(lines), args.output)
    return 0


def cmd_validate(args) -> int:
    errors = []
    try:
        config = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
    except Exception as exc:
        print(f"config: cannot read {args.config}: {exc}", file=sys.stderr)
        print("Fix: run from the patch-pulse folder, or pass --config PATH.", file=sys.stderr)
        return 1
    config_errors = validate_config(config)
    print(f"config {args.config}: " + ("OK" if not config_errors else "INVALID"))
    errors += config_errors
    if args.input:
        try:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
            input_errors = validate_vulnerabilities(data)
        except Exception as exc:
            input_errors = [f"cannot read input: {exc}"]
        print(f"input {args.input}: " + ("OK" if not input_errors else "INVALID"))
        errors += input_errors
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    return 1 if errors else 0


def cmd_remediate(args) -> int:
    settings = Settings.from_env()
    if args.dry_run:
        settings = dataclasses.replace(settings, dry_run=True)
    audit = AuditLogger(settings.audit_file)
    policy = GovernancePolicy.from_file(args.config)
    from app.governance.decision import RemediationContext
    context = RemediationContext.from_settings(
        settings, actor=getattr(args, "actor", None) or "operator",
        jira_approval_ref=getattr(args, "jira_approved", None),
        cab_approval_ref=getattr(args, "cab_approved", None))
    from app.execution_guard import ExecutionGuard
    from app.rollback import RollbackExecutor
    orchestrator = RemediationOrchestrator(
        settings, policy, audit, context=context,
        rollback_executor=RollbackExecutor(
            dry_run=not getattr(args, "execute_rollback", False),
            guard=ExecutionGuard.from_settings(settings)),
        previous_version=getattr(args, "previous_version", None))
    vulnerabilities = load_vulnerabilities(args.input)
    results = [orchestrator.process(v) for v in vulnerabilities]
    print(json.dumps(results, indent=2))
    return 0 if all(r["success"] for r in results) else 2


def cmd_llm(args) -> int:
    """OWASP LLM Top 10: list / show / check."""
    if args.llm_command == "list":
        risks = list_risks()
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in risks], indent=2))
        elif args.format == "html":
            import html as _html
            rows = "".join(f"<tr><td>{_html.escape(r.llm_id)}</td>"
                           f"<td>{_html.escape(r.name)}</td>"
                           f"<td>{_html.escape(r.description)}</td></tr>"
                           for r in risks)
            print("<!DOCTYPE html><html><head><meta charset='utf-8'>"
                  "<title>OWASP LLM Top 10</title></head><body>"
                  "<h1>AI risks (OWASP LLM Top 10)</h1><table border='1'>"
                  "<tr><th>ID</th><th>Risk</th><th>What it means</th></tr>"
                  f"{rows}</table></body></html>")
        elif args.format == "markdown":
            print("| ID | Risk | Description |\n|---|---|---|")
            for r in risks:
                print(f"| {r.llm_id} | {r.name} | {r.description} |")
        else:
            for r in risks:
                print(f"{r.llm_id}: {r.name} — {r.description}")
        return 0
    if args.llm_command == "show":
        risk = get_risk(args.llm_id)
        if not risk:
            print(f"Unknown LLM id {args.llm_id!r} (expected LLM01-LLM10)",
                  file=sys.stderr)
            print("Fix: run python -m app.main llm list", file=sys.stderr)
            return 1
        if args.format == "json":
            print(json.dumps(risk.to_dict(), indent=2))
        else:
            print(f"{risk.llm_id}: {risk.name}")
            print(risk.description)
            print(f"Mitigation: {risk.mitigation}")
            print(f"Keywords: {', '.join(risk.keywords)}")
        return 0
    # check: free text and/or an input file. Exit 2 if anything tagged (CI).
    results = []
    if args.text:
        found = tag_text(args.text)
        results.append({"input": args.text,
                        "llm_tags": [r.llm_id for r in found],
                        "llm_risks": [r.name for r in found]})
    if args.input:
        for vuln in load_vulnerabilities(args.input):
            tag = tag_vulnerability(vuln)
            results.append({"vulnerability_id": vuln.vulnerability_id,
                            "title": vuln.title, **tag})
    if not results:
        print("llm check needs text or --input FILE", file=sys.stderr)
        return 1
    tagged = [r for r in results if r["llm_tags"]]
    if args.format == "json":
        print(json.dumps({"checked": len(results), "tagged": len(tagged),
                          "results": results}, indent=2))
    else:
        for r in results:
            label = r.get("vulnerability_id") or r.get("input")
            print(f"{label}: {', '.join(r['llm_tags']) if r['llm_tags'] else 'no LLM risk matched'}")
        print(f"\n{len(tagged)}/{len(results)} tagged with OWASP LLM risks.")
    return 2 if tagged else 0



def cmd_check(args) -> int:
    """Safe live web/IP check. Authorised targets only."""
    if not (args.i_own_this or args.authorized):
        print("WARNING: live checks send real requests to the target.\n"
              "Only check a website/IP you own or are authorised to test.\n"
              "Fix: re-run with --i-own-this to confirm it is yours.",
              file=sys.stderr)
        return 1
    print("Authorised safe check only: DNS, headers, TLS, robots/security.txt"
          + (", common ports" if args.ports else "") + ". No exploitation.",
          file=sys.stderr)
    try:
        result = check_target(args.target, ports=args.ports,
                              timeout=args.timeout,
                              allow_private=getattr(args, "allow_private", False))
    except ValueError as exc:
        print(f"patch-pulse check: {exc}", file=sys.stderr)
        return 1
    if args.format == "html":
        import html as _html
        body = _html.escape(render_check_markdown(result))
        _emit("<!DOCTYPE html><html><head><meta charset='utf-8'>"
              "<title>Patch Pulse live check</title></head><body>"
              f"<pre>{body}</pre></body></html>\n", args.output)
    else:
        render = {"table": render_check_table, "json": render_check_json,
                  "markdown": render_check_markdown}[args.format]
        _emit(render(result), args.output)
    return exit_code_for(result)



def cmd_all(args) -> int:
    """All-in-one summary: scan + SLA + OWASP LLM + dry-run plan.

    Exit 2 if any vulnerability is SLA-overdue (same as `sla`), else 0.
    """
    rows = _rows(args)
    summary = summarize(rows)
    plan = build_plan(rows)
    overdue = [r for r in rows if r["sla_status"] == "overdue"]
    due_soon = [r for r in rows if r["sla_status"] == "due-soon"]
    llm_rows = [r for r in rows if r.get("llm_id")]
    if args.format == "json":
        payload = {
            "dry_run": True,
            "summary": summary,
            "scan": rows,
            "sla": {"overdue": len(overdue), "due_soon": len(due_soon),
                    "by_sla_status": summary["by_sla_status"]},
            "llm": {"tagged": summary["llm_tagged"],
                    "by_llm_risk": summary["by_llm_risk"],
                    "items": [{"vulnerability_id": r["vulnerability_id"],
                               "llm_id": r["llm_id"], "llm_risk": r["llm_risk"]}
                              for r in llm_rows]},
            "plan": plan,
        }
        _emit(json.dumps(payload, indent=2) + "\n", args.output)
    elif args.format == "html":
        _emit(EXPORTERS["html"](rows, summary), args.output)
    elif args.format == "markdown":
        lines = [EXPORTERS["markdown"](rows, summary).rstrip(), "",
                 "## SLA", "",
                 f"Overdue: **{len(overdue)}**  |  Due soon: **{len(due_soon)}**  |  "
                 f"By status: {summary['by_sla_status']}", "",
                 "## OWASP LLM", "",
                 f"LLM-tagged: **{summary['llm_tagged']}** {summary['by_llm_risk']}"]
        lines += [f"- {r['vulnerability_id']}: {r['llm_id']} {r['llm_risk']}"
                  for r in llm_rows] or ["- No OWASP LLM risks tagged."]
        lines += ["", "## Plan (dry-run)", ""]
        lines += [f"- [{p['vulnerability_id']}] {p['asset']} "
                  f"(Tier {p['tier']}, due {p['due_date']}, {p['sla_status']}) "
                  f"- Gate: {p['gate']}" for p in plan]
        _emit("\n".join(lines) + "\n", args.output)
    else:
        lines = ["Patch Pulse - all-in-one summary", "",
                 "=== Scan ===", render_table(rows, color=not args.no_color), "",
                 f"Total: {summary['total']}  By severity: {summary['by_severity']}  "
                 f"By tier: {summary['by_tier']}", "",
                 "=== SLA ===",
                 f"Overdue: {len(overdue)}  Due soon: {len(due_soon)}  "
                 f"By status: {summary['by_sla_status']}"]
        lines += [f"  OVERDUE {r['vulnerability_id']} {r['asset']} "
                  f"due {r['due_date']} ({r['days_remaining']} days)"
                  for r in overdue]
        lines += ["", "=== OWASP LLM ===",
                  f"LLM-tagged: {summary['llm_tagged']} {summary['by_llm_risk']}"]
        lines += [f"  {r['vulnerability_id']}: {r['llm_id']} {r['llm_risk']}"
                  for r in llm_rows] or ["  No OWASP LLM risks tagged."]
        lines += ["", "=== Plan (dry-run, nothing executed) ==="]
        for item in plan:
            lines.append(f"[{item['vulnerability_id']}] {item['asset']} "
                         f"({item['severity']}, Tier {item['tier']}, "
                         f"due {item['due_date']}, {item['sla_status']})")
            lines.append(f"  Gate: {item['gate']}")
            lines += [f"  {i}. {step}" for i, step in enumerate(item["steps"], 1)]
        _emit("\n".join(lines) + "\n", args.output)
    return 2 if overdue else 0


def _repo_path(relative: str) -> Path:
    """Find a bundled file from cwd or from the installed package location."""
    candidates = [Path(relative), Path(__file__).resolve().parent.parent / relative]
    return next((c for c in candidates if c.exists()), candidates[0])


def cmd_demo(args) -> int:
    """Safe demo on sample data: no network, nothing is changed.

    Shows scan + deadlines + AI risks + fix plan in simple words.
    Always exits 0 when the demo itself works (sample data may be late).
    """
    print(banner(VERSION))
    print("\nDemo with sample data. Nothing will be changed.\n")
    sample = _repo_path("examples/vulnerabilities.json")
    config = _repo_path("config/config.yaml")
    ns = _menu_ns(input=str(sample), config=str(config), format="table",
                  no_color=not use_color())
    print("1) Problems in the sample file:")
    cmd_scan(ns)
    print("\n2) Fix plan (dry-run = safe preview, changes nothing):")
    cmd_plan(_menu_ns(input=str(sample), config=str(config), format="text"))
    print("3) AI risks (OWASP LLM) in the AI sample file:")
    llm_sample = _repo_path("examples/llm-vulnerabilities.json")
    cmd_llm(_menu_ns(llm_command="check", input=str(llm_sample), format="text"))
    if getattr(args, "html", None):
        rows = _rows(ns)
        _emit(EXPORTERS["html"](rows, summarize(rows)), args.html)
        print(f"\nOpen the report in your browser: {args.html}")
    print("\nDemo done. Next: python -m app.main   (menu)")
    print("Your own file: python -m app.main all --input YOUR_FILE.json")
    return 0



MENU_TEXT = """\
  1  Check a website / IP (live check, own site only)
  2  See problems in a file (scan)
  3  What is late? (SLA deadlines)
  4  Make a report (json/csv/markdown/html)
  5  AI risks (OWASP LLM Top 10)
  6  Fix plan - safe preview (dry-run plan)
  7  Check my files are OK (validate)
  8  Try the demo (sample data, safe)
  0  Exit"""

_DEFAULT_INPUT = "examples/vulnerabilities.json"
_DEFAULT_CONFIG = "config/config.yaml"


def _menu_ns(**overrides) -> argparse.Namespace:
    """Namespace with every attribute the cmd_* functions may read."""
    base = dict(input=_DEFAULT_INPUT, config=_DEFAULT_CONFIG, as_of=None,
                severity=None, environment=None, tier=None, format="table",
                output=None, llm=None, llm_only=False, no_color=False,
                overdue_only=False, dry_run=False, llm_command="list",
                llm_id="LLM01", text=None, target="", i_own_this=False,
                authorized=False, ports=False, timeout=5.0, html=None,
                allow_private=False)
    base.update(overrides)
    return argparse.Namespace(**base)


def _ask(input_fn, prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    answer = input_fn(f"{prompt}{suffix}: ").strip()
    return answer or default


def _yes(input_fn, prompt: str) -> bool:
    return _ask(input_fn, f"{prompt} (y/n)", "n").lower() in ("y", "yes")


def _menu_action(choice: str, input_fn):
    """Build (callable, args) for a menu choice, or None to exit/skip.

    Callables are looked up in globals() at dispatch time so tests can
    monkeypatch app.main.cmd_*.
    """
    if choice == "1":
        target = _ask(input_fn, "Target URL / host / IP (own/authorised only)")
        if not target:
            print("No target given - cancelled.")
            return None
        own = _yes(input_fn, "Do you own / are you authorised to test it?")
        ports = _yes(input_fn, "Also check common ports?")
        return globals()["cmd_check"], _menu_ns(
            target=target, i_own_this=own, ports=ports)
    if choice in ("2", "3", "4", "6"):
        path = _ask(input_fn, "Vulnerability JSON file", _DEFAULT_INPUT)
        if choice == "2":
            return globals()["cmd_scan"], _menu_ns(input=path)
        if choice == "3":
            return globals()["cmd_sla"], _menu_ns(input=path)
        if choice == "6":
            return globals()["cmd_plan"], _menu_ns(input=path, format="text")
        fmt = _ask(input_fn, "Report format (json/csv/markdown/html)", "html").lower()
        if fmt not in ("json", "csv", "markdown", "html"):
            print(f"Unknown format {fmt!r} - using html.")
            fmt = "html"
        output = _ask(input_fn, "Output file (blank = print here)") or None
        return globals()["cmd_report"], _menu_ns(
            input=path, format=fmt, output=output)
    if choice == "5":
        request = _ask(
            input_fn,
            "OWASP LLM: 'list', 'show LLM01', or 'check <text>'", "list")
        parts = request.split(maxsplit=1)
        verb = parts[0].lower() if parts else "list"
        rest = parts[1] if len(parts) > 1 else ""
        if verb == "show":
            return globals()["cmd_llm"], _menu_ns(
                llm_command="show", llm_id=rest or "LLM01", format="text")
        if verb == "check":
            return globals()["cmd_llm"], _menu_ns(
                llm_command="check", text=rest or None, format="text")
        return globals()["cmd_llm"], _menu_ns(llm_command="list", format="table")
    if choice == "7":
        path = _ask(input_fn, "Vulnerability JSON file", _DEFAULT_INPUT)
        return globals()["cmd_validate"], _menu_ns(input=path)
    if choice == "8":
        return globals()["cmd_demo"], _menu_ns(html=None)
    return None


def run_menu(input_fn=input) -> int:
    """Interactive all-in-one menu. Loops until 0 / EOF / Ctrl-C."""
    print(banner(VERSION))
    while True:
        print("\n" + MENU_TEXT)
        try:
            choice = input_fn("Choose 0-8: ").strip()
            if choice == "0":
                print("Bye.")
                return 0
            if choice not in ("1", "2", "3", "4", "5", "6", "7", "8"):
                print(f"Unknown choice {choice!r} - enter a number 0-8.")
                continue
            action = _menu_action(choice, input_fn)
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            return 0
        if action is None:
            continue
        func, args = action
        try:
            code = func(args)
        except Exception as exc:  # keep the menu alive on a bad file etc.
            print(friendly_error(exc), file=sys.stderr)
            continue
        if code:
            print(f"(finished with exit code {code})")


def cmd_menu(args) -> int:
    return run_menu()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch-pulse",
        description="Patch Pulse v2.1 - governed vulnerability remediation CLI (Linux-only)")
    parser.add_argument("--version", action="version", version=f"patch-pulse {VERSION}")
    _add_linux_flag(parser)
    # No subcommand = interactive all-in-one menu (see main()).
    sub = parser.add_subparsers(dest="command", required=False)

    menu = sub.add_parser("menu", help="Interactive all-in-one menu (default)")
    menu.set_defaults(func=cmd_menu)
    _add_linux_flag(menu)

    all_cmd = sub.add_parser(
        "all", help="All-in-one: scan + SLA + OWASP LLM + dry-run plan summary")
    _add_common(all_cmd)
    all_cmd.add_argument("--format", choices=["table", "json", "markdown", "html"],
                         default="table")
    all_cmd.add_argument("--output", help="Write summary to this file instead of stdout")
    all_cmd.add_argument("--no-color", action="store_true")
    all_cmd.set_defaults(func=cmd_all)
    _add_linux_flag(all_cmd)

    scan = sub.add_parser("scan", help="Classify vulnerabilities + SLA summary")
    _add_common(scan)
    scan.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    scan.add_argument("--environment")
    scan.add_argument("--tier", type=int, choices=[1, 2, 3])
    scan.add_argument("--format", choices=["table", "json", "csv", "markdown", "html"],
                      default="table")
    scan.add_argument("--output", help="Write export to this file instead of stdout")
    scan.add_argument("--llm", help="Only rows tagged with this OWASP LLM id, e.g. LLM01")
    scan.add_argument("--llm-only", action="store_true",
                      help="Only rows tagged with any OWASP LLM risk")
    scan.add_argument("--no-color", action="store_true")
    scan.set_defaults(func=cmd_scan)
    _add_linux_flag(scan)

    report = sub.add_parser("report", help="Export JSON/CSV/Markdown/HTML report")
    _add_common(report)
    report.add_argument("--format", choices=["json", "csv", "markdown", "html"], default="markdown")
    report.add_argument("--output", help="Output file (default: stdout)")
    report.set_defaults(func=cmd_report)
    _add_linux_flag(report)

    sla = sub.add_parser("sla", help="SLA due dates (exit 2 if any overdue)")
    _add_common(sla)
    sla.add_argument("--overdue-only", action="store_true")
    sla.add_argument("--format", choices=["table", "json", "csv", "markdown", "html"],
                     default="table")
    sla.add_argument("--output")
    sla.add_argument("--no-color", action="store_true")
    sla.set_defaults(func=cmd_sla)
    _add_linux_flag(sla)

    plan = sub.add_parser("plan", help="Dry-run remediation plan (executes nothing)")
    _add_common(plan)
    plan.add_argument("--format", choices=["text", "json"], default="text")
    plan.add_argument("--output")
    plan.set_defaults(func=cmd_plan)
    _add_linux_flag(plan)

    validate = sub.add_parser("validate", help="Validate config and optional input")
    validate.add_argument("--config", default="config/config.yaml")
    validate.add_argument("--input", help="Optional vulnerability JSON to validate")
    validate.set_defaults(func=cmd_validate)
    _add_linux_flag(validate)

    remediate = sub.add_parser("remediate", help="Governed remediation (dry-run by default)")
    remediate.add_argument("--input", required=True, help="Vulnerability JSON file")
    remediate.add_argument("--config", default="config/config.yaml")
    remediate.add_argument("--dry-run", action="store_true",
                           help="Force dry-run even if env enables real runs")
    remediate.add_argument("--jira-approved", metavar="REF",
                           help="Approved Jira change reference (Tier 2 execution gate)")
    remediate.add_argument("--cab-approved", metavar="REF",
                           help="CAB approval reference (Tier 3 manual gate)")
    remediate.add_argument("--execute-rollback", action="store_true",
                           help="Really execute rollback on failure "
                                "(default: dry-run preview only)")
    remediate.add_argument("--previous-version", metavar="VERSION",
                           help="Pre-change package version for rollback")
    remediate.add_argument("--actor", default="operator",
                           help="Actor recorded in audit events")
    remediate.set_defaults(func=cmd_remediate)
    _add_linux_flag(remediate)

    llm = sub.add_parser("llm", help="OWASP LLM Top 10 (LLM01-LLM10)")
    llm_sub = llm.add_subparsers(dest="llm_command", required=True)
    llm_list = llm_sub.add_parser("list", help="List LLM01-LLM10")
    llm_list.add_argument("--format", choices=["table", "json", "markdown", "html"],
                          default="table")
    llm_list.set_defaults(func=cmd_llm)
    _add_linux_flag(llm_list)
    llm_show = llm_sub.add_parser("show", help="Show one risk, e.g. LLM01")
    llm_show.add_argument("llm_id")
    llm_show.add_argument("--format", choices=["text", "json"], default="text")
    llm_show.set_defaults(func=cmd_llm)
    _add_linux_flag(llm_show)
    llm_check = llm_sub.add_parser(
        "check", help="Tag text or a vulnerability file (exit 2 if tagged)")
    llm_check.add_argument("text", nargs="?", help="Free text to tag")
    llm_check.add_argument("--input", help="Vulnerability JSON file to tag")
    llm_check.add_argument("--format", choices=["text", "json"], default="text")
    llm_check.set_defaults(func=cmd_llm)
    _add_linux_flag(llm_check)

    demo = sub.add_parser(
        "demo", help="Try sample data safely (no network, changes nothing)")
    demo.add_argument("--html", metavar="FILE",
                      help="Also save an HTML report to this file")
    demo.set_defaults(func=cmd_demo)
    _add_linux_flag(demo)

    check = sub.add_parser(
        "check", help="Safe live web/IP check (authorised targets only)")
    check.add_argument("target", help="URL, host, host:port, or IP to check")
    check.add_argument("--i-own-this", action="store_true",
                       help="Confirm you own / are authorised to test this target (required)")
    check.add_argument("--authorized", action="store_true",
                       help="Alias for --i-own-this")
    check.add_argument("--allow-private", action="store_true",
                       help="Allow private/loopback/LAN targets (SSRF "
                            "protection blocks them by default; own "
                            "authorised targets only)")
    check.add_argument("--ports", action="store_true",
                       help="Also TCP-connect check common ports (21,22,23,80,443,3306,...)")
    check.add_argument("--timeout", type=float, default=5.0,
                       help="Per-request timeout seconds (0.1-30, default 5)")
    check.add_argument("--format", choices=["table", "json", "markdown", "html"],
                       default="table")
    check.add_argument("--output", help="Write result to this file instead of stdout")
    check.set_defaults(func=cmd_check)
    _add_linux_flag(check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ensure_linux(allow_non_linux=getattr(args, "allow_non_linux", False))
    except UnsupportedPlatformError as exc:
        print(f"patch-pulse: {exc}", file=sys.stderr)
        return 1
    try:
        if not getattr(args, "command", None):
            return run_menu()
        return args.func(args)
    except Exception as exc:
        print(friendly_error(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
