"""Linux-only platform guard for Patch Pulse v2.

Patch Pulse targets Linux hosts (Ansible control node + Linux patching),
so the CLI refuses to run on other platforms. ``--allow-non-linux``
exists only so tests / development on another OS can exercise the CLI;
it is not a supported way to run remediation.
"""
from __future__ import annotations

import sys


class UnsupportedPlatformError(RuntimeError):
    """Raised when Patch Pulse is run on a non-Linux platform."""


def is_linux(platform_name: str | None = None) -> bool:
    """True on Linux. ``platform_name`` defaults to ``sys.platform``.

    Read dynamically (not captured at import) so tests can monkeypatch
    ``sys.platform``.
    """
    return (sys.platform if platform_name is None else platform_name).startswith("linux")


def ensure_linux(allow_non_linux: bool = False,
                 platform_name: str | None = None) -> None:
    """Raise UnsupportedPlatformError unless on Linux (or explicitly allowed)."""
    if allow_non_linux or is_linux(platform_name):
        return
    detected = sys.platform if platform_name is None else platform_name
    raise UnsupportedPlatformError(
        f"Patch Pulse v2 is Linux-only and cannot run on {detected!r}. "
        "Run it on a Linux host, in the provided Linux Docker image, "
        "or under WSL2. (--allow-non-linux exists only for tests/development "
        "and is not supported for remediation.)"
    )
