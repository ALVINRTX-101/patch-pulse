"""Friendly terminal UI helpers: colour banner + plain-English errors.

Stdlib only. Colour is used only on a real terminal and is disabled by
the standard ``NO_COLOR`` environment variable.
"""
from __future__ import annotations

import json
import os
import sys

# Simple words for jargon shown to first-time users.
GLOSSARY = {
    "SLA": "deadline to fix a problem",
    "Tier 1": "low-risk fix, can run automatically in dev/staging",
    "Tier 2": "normal fix, needs an approved Jira change first",
    "Tier 3": "critical fix, needs manual CAB approval, never automatic",
    "dry-run": "safe preview - shows the plan, changes nothing",
    "OWASP LLM": "top 10 risks for AI / chatbot apps",
}

_RESET = "\033[0m"
_BOLD = "\033[1m"
_CYAN = "\033[96m"
_GREEN = "\033[92m"
_YELLOW = "\033[93m"
_RED = "\033[91m"


def use_color(stream=None) -> bool:
    """True when colour output is safe: a TTY and NO_COLOR not set."""
    if os.environ.get("NO_COLOR"):
        return False
    stream = stream if stream is not None else sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def banner(version: str, color: bool | None = None) -> str:
    """Colour banner for the menu / demo. Plain text when colour is off."""
    lines = [
        "========================================",
        f"  Patch Pulse v{version}  (Linux)",
        "  Find problems. Fix them safely.",
        "========================================",
    ]
    if color is None:
        color = use_color()
    if not color:
        return "\n".join(lines)
    return (f"{_CYAN}{lines[0]}{_RESET}\n"
            f"{_BOLD}{_GREEN}{lines[1]}{_RESET}\n"
            f"{_YELLOW}{lines[2]}{_RESET}\n"
            f"{_CYAN}{lines[3]}{_RESET}")


def friendly_error(exc: BaseException) -> str:
    """Turn an exception into a short message + a 'Fix:' hint.

    Never hides the original error text; it just adds plain words and
    the most likely next step.
    """
    detail = str(exc) or exc.__class__.__name__
    if isinstance(exc, FileNotFoundError):
        name = exc.filename or detail
        return (f"File not found: {name}\n"
                "Fix: check the file path, or run the demo first: "
                "python -m app.main demo")
    if isinstance(exc, IsADirectoryError):
        return (f"That is a folder, not a file: {exc.filename or detail}\n"
                "Fix: give the full path to a .json file, e.g. "
                "--input examples/vulnerabilities.json")
    if isinstance(exc, PermissionError):
        return (f"No permission: {exc.filename or detail}\n"
                "Fix: check file permissions (chmod +r FILE) or pick "
                "an output path you can write to.")
    if isinstance(exc, json.JSONDecodeError):
        return (f"That file is not valid JSON ({detail}).\n"
                "Fix: compare it with examples/vulnerabilities.json - "
                "a list of problems in [ { ... }, { ... } ] form.")
    if isinstance(exc, KeyError):
        return (f"Missing setting: {detail}\n"
                "Fix: check config/config.yaml, or run: "
                "python -m app.main validate")
    if isinstance(exc, ValueError):
        hint = ("Fix: run python -m app.main validate --input YOUR_FILE "
                "to see what is wrong, and compare with "
                "examples/vulnerabilities.json.")
        if "date" in detail.lower():
            hint = "Fix: use a date like 2026-12-29 (YYYY-MM-DD)."
        return f"{detail}\n{hint}"
    return (f"Something went wrong: {detail}\n"
            "Fix: run python -m app.main demo to check the tool works, "
            "then try your command again.")
