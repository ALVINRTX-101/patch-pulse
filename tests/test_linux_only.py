"""Linux-exclusive platform guard: mock sys.platform (import first!)."""
import sys

import pytest

from app.linux_only import UnsupportedPlatformError, ensure_linux, is_linux
from app.main import main


@pytest.mark.parametrize("name,expected", [
    ("linux", True), ("linux2", True), ("win32", False),
    ("darwin", False), ("freebsd14", False), ("", False),
])
def test_is_linux(name, expected):
    assert is_linux(name) is expected


def test_ensure_linux_allows_linux_and_bypass():
    ensure_linux(platform_name="linux")
    ensure_linux(allow_non_linux=True, platform_name="win32")


@pytest.mark.parametrize("name", ["win32", "darwin"])
def test_ensure_linux_rejects_non_linux(name):
    with pytest.raises(UnsupportedPlatformError, match="Linux-only"):
        ensure_linux(platform_name=name)


def test_cli_blocked_on_windows(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "win32")
    assert main(["llm", "list"]) == 1
    assert "Linux-only" in capsys.readouterr().err


def test_cli_blocked_on_macos(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert main(["validate"]) == 1
    assert "darwin" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [
    ["--allow-non-linux", "llm", "show", "LLM01"],   # before subcommand
    ["llm", "list", "--allow-non-linux"],            # after subcommand
    ["scan", "--input", "examples/vulnerabilities.json", "--allow-non-linux"],
])
def test_cli_allow_non_linux_bypass_for_tests(monkeypatch, argv):
    monkeypatch.setattr(sys, "platform", "win32")
    assert main(argv) == 0


def test_cli_runs_on_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert main(["llm", "show", "LLM01"]) == 0


def test_no_windows_playbook_references():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    assert not (root / "ansible" / "patch_windows.yml").exists()
    for path in [root / "README.md", root / "app" / "reporting.py",
                 root / "app" / "remediation" / "orchestrator.py"]:
        assert "patch_windows" not in path.read_text(encoding="utf-8")
