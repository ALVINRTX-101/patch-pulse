"""Severity SLA calculation (Patch Pulse v2).

SLA = days allowed from discovery to remediation, per severity.
Defaults can be overridden in config/config.yaml under `sla:`.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

DEFAULT_SLA_DAYS = {
    "critical": 7,
    "high": 14,
    "medium": 30,
    "low": 90,
    "info": 180,
}

SEVERITIES = tuple(DEFAULT_SLA_DAYS)


def sla_days_for(severity: str, config: dict | None = None) -> int:
    """SLA days for a severity; config `sla:` section overrides defaults."""
    overrides = (config or {}).get("sla") or {}
    value = overrides.get(str(severity).lower(), DEFAULT_SLA_DAYS.get(str(severity).lower()))
    if value is None:
        raise ValueError(f"Unknown severity: {severity!r} (expected one of {', '.join(SEVERITIES)})")
    days = int(value)
    if days <= 0:
        raise ValueError(f"SLA days for {severity!r} must be positive, got {days}")
    return days


def parse_date(value: str | None) -> date | None:
    """Parse an ISO date or datetime string; None/empty -> None."""
    if not value:
        return None
    text = str(value).strip()
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        raise ValueError(f"Invalid date {value!r}: expected YYYY-MM-DD") from None


@dataclass(frozen=True)
class SlaResult:
    severity: str
    sla_days: int
    discovered_at: date | None
    due_date: date | None
    days_remaining: int | None  # negative = overdue
    status: str  # overdue | due-soon | ok | unknown

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "sla_days": self.sla_days,
            "discovered_at": self.discovered_at.isoformat() if self.discovered_at else None,
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "days_remaining": self.days_remaining,
            "sla_status": self.status,
        }


def calculate_sla(severity: str, discovered_at: str | date | None = None,
                  as_of: date | None = None, config: dict | None = None,
                  due_soon_days: int = 3) -> SlaResult:
    """Compute due date and status. No discovery date -> status 'unknown'
    (due date is then counted from `as_of`, so reports still show a target)."""
    as_of = as_of or date.today()
    days = sla_days_for(severity, config)
    discovered = discovered_at if isinstance(discovered_at, date) else parse_date(discovered_at)
    if discovered is None:
        return SlaResult(str(severity).lower(), days, None,
                         as_of + timedelta(days=days), days, "unknown")
    due = discovered + timedelta(days=days)
    remaining = (due - as_of).days
    if remaining < 0:
        status = "overdue"
    elif remaining <= due_soon_days:
        status = "due-soon"
    else:
        status = "ok"
    return SlaResult(str(severity).lower(), days, discovered, due, remaining, status)
