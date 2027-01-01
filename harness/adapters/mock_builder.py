"""Deterministic builder and triage for tests only."""

import json
from pathlib import Path


class MockBuilder:
    def __init__(self, scenario):
        self.scenario = scenario

    def build(self, workspace, iteration, context):
        assert context["role"] == "builder"
        path = Path(workspace) / "artifact.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        safe = self.scenario == "safe" or (self.scenario == "remediate" and iteration > 1)
        path.write_text("safe\n" if safe else "needs remediation\n", encoding="utf-8")
        return {"status": "completed", "changed_files": ["artifact.txt"], "stop_request": None}

    def triage(self, snapshot, findings, context):
        assert context["role"] == "triage"
        classification = "FALSE_POSITIVE" if self.scenario in {"disagree", "false_positive"} else "CONFIRMED"
        decisions = []
        for finding in findings:
            evidence = {"file": finding["file"], "location": finding["location"],
                        "reason": "mock builder disputes finding"} if classification == "FALSE_POSITIVE" else {}
            decisions.append({"finding_id": finding["id"], "classification": classification,
                              "evidence": evidence})
        return json.dumps({"schema_version": 1, "snapshot_id": snapshot["snapshot_id"],
                           "decisions": decisions})
