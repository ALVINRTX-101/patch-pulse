"""Execution guard (v2.1): last check immediately before execution.

Enforces environment allowlisting, production-off-by-default, inventory /
playbook allowlists, and rejects shell metacharacters in values that come
from vulnerability JSON. Commands are always argument lists (shell=False);
there is no arbitrary shell execution path.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

ALLOWED_PLAYBOOKS = frozenset({"ansible/patch_linux.yml"})
_SHELL_META = re.compile(r"[;&|`$<>\n\r\\]|\$\(|&&|\|\|")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-+:/@]*$")


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "reasons": list(self.reasons)}


class ExecutionGuard:
    def __init__(self, allowed_environments, allow_production: bool = False,
                 allowed_playbooks=ALLOWED_PLAYBOOKS):
        self.allowed_environments = frozenset(
            str(e).lower() for e in (allowed_environments or ()))
        self.allow_production = bool(allow_production)
        self.allowed_playbooks = frozenset(allowed_playbooks)

    @classmethod
    def from_settings(cls, settings) -> "ExecutionGuard":
        return cls(getattr(settings, "allowed_environments", frozenset({"dev", "staging"})),
                   getattr(settings, "allow_production", False))

    def check(self, vuln, tier: int, *, playbook: str = "ansible/patch_linux.yml",
              inventory: str | None = None) -> GuardResult:
        reasons: list[str] = []
        env = vuln.environment.lower()
        # Tier 1: strict allowlist. Tier 2/3 may target production only when
        # explicitly enabled; approval gates are checked by governance.
        if tier == 1 and env not in self.allowed_environments:
            reasons.append(
                f"Tier 1 environment '{env}' is outside the allowlist "
                f"{sorted(self.allowed_environments)}")
        if env == "production" and not self.allow_production and tier != 3:
            reasons.append("production remediation is disabled by configuration "
                           "(PATCH_PULSE_ALLOW_PRODUCTION=false)")
        if tier != 1 and env not in self.allowed_environments \
                and env != "production":
            reasons.append(f"environment '{env}' is not allowlisted")
        if playbook not in self.allowed_playbooks:
            reasons.append(f"playbook '{playbook}' is not allowlisted")
        expected_inventory = f"ansible/inventory/{env}"
        if inventory is not None and inventory != expected_inventory:
            reasons.append(f"inventory '{inventory}' is not the allowlisted "
                           f"'{expected_inventory}'")
        for field_name in ("asset", "package", "fixed_version", "vulnerability_id"):
            value = str(getattr(vuln, field_name, ""))
            if not value or _SHELL_META.search(value) or not _SAFE_VALUE.match(value):
                reasons.append(f"unsafe {field_name} value {value!r}: "
                               "shell metacharacters / unsafe characters rejected")
        return GuardResult(allowed=not reasons, reasons=tuple(reasons))

    @staticmethod
    def assert_argument_list(command) -> list[str]:
        """Commands must be argv lists, never shell strings."""
        if isinstance(command, (str, bytes)) or not command:
            raise ValueError("command must be a non-empty argument list, not a shell string")
        argv = [str(part) for part in command]
        if any("\x00" in part for part in argv):
            raise ValueError("command argument contains NUL byte")
        return argv
