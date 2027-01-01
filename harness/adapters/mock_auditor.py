"""Deterministic frozen-snapshot auditor and one-round reassessment."""

import json
from pathlib import Path


def _finding():
    return {"id": "MOCK-001", "severity": "HIGH", "category": "correctness",
            "file": "artifact.txt", "location": "line 1", "description": "Artifact still requires remediation",
            "attack_or_failure_path": "Task remains incomplete", "evidence": "first line is needs remediation",
            "verification_method": "read frozen artifact", "blocks_current_task": True,
            "remediation_direction": "replace with safe output"}


class MockAuditor:
    def __init__(self, scenario):
        self.scenario = scenario

    def audit(self, snapshot, context):
        assert context["role"] == "auditor"
        content = (Path(snapshot["snapshot_path"]) / "artifact.txt").read_text(encoding="utf-8")
        findings = [_finding()] if content != "safe\n" or self.scenario == "false_positive" else []
        verdict = "BLOCKED" if findings else "SAFE"
        return json.dumps({"schema_version": 1, "snapshot_id": snapshot["snapshot_id"],
                           "verdict": verdict, "findings": findings})

    def reassess(self, snapshot, audit, triage, context):
        assert context["role"] == "auditor" and context["snapshot_id"] == snapshot["snapshot_id"]
        if self.scenario == "false_positive":
            return json.dumps({"schema_version": 1, "snapshot_id": snapshot["snapshot_id"],
                               "verdict": "SAFE", "findings": []})
        # A disagreement is deliberately unresolved in the other scenarios.
        return json.dumps(audit)
