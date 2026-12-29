"""Remediation state machine (v2.1).

A vulnerability is never COMPLETED just because Ansible exited 0:
EXECUTING -> VERIFYING -> COMPLETED, and a failed verification goes to
VERIFICATION_FAILED / ROLLBACK_REQUIRED instead.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class State(str, Enum):
    DISCOVERED = "DISCOVERED"
    CLASSIFIED = "CLASSIFIED"
    PLANNED = "PLANNED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    ROLLBACK_REQUIRED = "ROLLBACK_REQUIRED"
    CANCELLED = "CANCELLED"


TRANSITIONS: dict[State, frozenset[State]] = {
    State.DISCOVERED: frozenset({State.CLASSIFIED, State.CANCELLED, State.REJECTED}),
    State.CLASSIFIED: frozenset({State.PLANNED, State.AWAITING_APPROVAL,
                                  State.AUTHORIZED, State.REJECTED, State.CANCELLED}),
    State.PLANNED: frozenset({State.AWAITING_APPROVAL, State.AUTHORIZED,
                               State.REJECTED, State.CANCELLED}),
    State.AWAITING_APPROVAL: frozenset({State.AUTHORIZED, State.REJECTED, State.CANCELLED}),
    State.AUTHORIZED: frozenset({State.EXECUTING, State.CANCELLED, State.REJECTED}),
    State.EXECUTING: frozenset({State.VERIFYING, State.FAILED, State.ROLLBACK_REQUIRED}),
    State.VERIFYING: frozenset({State.COMPLETED, State.VERIFICATION_FAILED,
                                 State.ROLLBACK_REQUIRED, State.FAILED}),
    State.VERIFICATION_FAILED: frozenset({State.ROLLBACK_REQUIRED, State.PLANNED}),
    State.ROLLBACK_REQUIRED: frozenset({State.PLANNED, State.CANCELLED, State.FAILED}),
    State.FAILED: frozenset({State.PLANNED, State.CANCELLED}),
    State.COMPLETED: frozenset(),
    State.REJECTED: frozenset(),
    State.CANCELLED: frozenset(),
}

TERMINAL = frozenset({State.COMPLETED, State.REJECTED, State.CANCELLED})


class InvalidTransition(ValueError):
    pass


@dataclass
class RemediationRecord:
    vulnerability_id: str
    state: State = State.DISCOVERED
    history: list[dict] = field(default_factory=list)

    def transition(self, to: State, reason: str = "") -> State:
        to = State(to)
        if to not in TRANSITIONS[self.state]:
            raise InvalidTransition(
                f"invalid remediation transition {self.state.value} -> {to.value}")
        self.history.append({
            "from": self.state.value, "to": to.value, "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        self.state = to
        return self.state

    def can(self, to: State) -> bool:
        return State(to) in TRANSITIONS[self.state]

    def to_dict(self) -> dict:
        return {"vulnerability_id": self.vulnerability_id,
                "state": self.state.value, "history": list(self.history)}
