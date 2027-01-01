"""Deterministic limits and external-action stops."""

import time


STOP_REQUESTS = frozenset({
    "ADMIN_ACTION_REQUIRED", "ELEVATION_REQUIRED", "SERVICE_MUTATION_REQUIRED",
    "ACL_MUTATION_REQUIRED", "PHYSICAL_INPUT_REQUIRED",
    "ARCHITECTURE_DECISION_REQUIRED", "UNRESOLVED_MODEL_DISAGREEMENT",
    "LIMIT_REACHED",
})


class Limits:
    def __init__(self, config):
        self.max_cycles = config["MAX_CYCLES"]
        self.max_runtime = config["MAX_RUNTIME"]
        self.max_repeated_finding = config["MAX_REPEATED_FINDING"]
        self.max_auditor_reassessments = config["MAX_AUDITOR_REASSESSMENTS"]
        self.started = time.monotonic()
        self.finding_counts = {}

    def runtime_exceeded(self):
        return time.monotonic() - self.started >= self.max_runtime

    def note_findings(self, findings):
        repeated = []
        for finding in findings:
            key = finding["id"]
            self.finding_counts[key] = self.finding_counts.get(key, 0) + 1
            if self.finding_counts[key] >= self.max_repeated_finding:
                repeated.append(key)
        return repeated


def stop_request(value):
    return value if value in STOP_REQUESTS else None
