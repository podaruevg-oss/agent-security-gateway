"""Explicit workflow states; only the orchestrator holds a StateMachine."""

from enum import Enum


class State(str, Enum):
    IDLE = "IDLE"
    BUILDER_RUNNING = "BUILDER_RUNNING"
    BUILDER_DONE = "BUILDER_DONE"
    TESTS_RUNNING = "TESTS_RUNNING"
    TESTS_FAILED = "TESTS_FAILED"
    SNAPSHOT_READY = "SNAPSHOT_READY"
    AUDITOR_RUNNING = "AUDITOR_RUNNING"
    AUDIT_DONE = "AUDIT_DONE"
    TRIAGE_RUNNING = "TRIAGE_RUNNING"
    REMEDIATION_REQUIRED = "REMEDIATION_REQUIRED"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    SAFE = "SAFE"
    BLOCKED = "BLOCKED"
    LIMIT_REACHED = "LIMIT_REACHED"
    ERROR = "ERROR"


_NEXT = {
    State.IDLE: {State.BUILDER_RUNNING, State.TESTS_RUNNING, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.BUILDER_RUNNING: {State.BUILDER_DONE, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.BUILDER_DONE: {State.TESTS_RUNNING, State.BLOCKED, State.ERROR},
    State.TESTS_RUNNING: {State.TESTS_FAILED, State.SNAPSHOT_READY, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.TESTS_FAILED: {State.BLOCKED},
    State.SNAPSHOT_READY: {State.AUDITOR_RUNNING, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.AUDITOR_RUNNING: {State.AUDIT_DONE, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.AUDIT_DONE: {State.TRIAGE_RUNNING, State.SAFE, State.HUMAN_REVIEW_REQUIRED, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.TRIAGE_RUNNING: {State.REMEDIATION_REQUIRED, State.SAFE, State.HUMAN_REVIEW_REQUIRED, State.BLOCKED, State.LIMIT_REACHED, State.ERROR},
    State.REMEDIATION_REQUIRED: {State.BUILDER_RUNNING, State.LIMIT_REACHED, State.BLOCKED},
}


class InvalidTransition(ValueError):
    pass


class StateMachine:
    def __init__(self):
        self.state = State.IDLE
        self.history = [self.state.value]

    def move(self, target: State):
        if target not in _NEXT.get(self.state, set()):
            raise InvalidTransition(f"{self.state.value} -> {target.value}")
        self.state = target
        self.history.append(target.value)

    def require(self, expected: State):
        if self.state != expected:
            raise InvalidTransition(f"expected {expected.value}; actual {self.state.value}")

    def can_move(self, target: State):
        return target in _NEXT.get(self.state, set())
