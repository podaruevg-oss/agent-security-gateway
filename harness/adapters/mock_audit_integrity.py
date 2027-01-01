"""Deterministic v2 audit actors for bounded snapshot protocol tests."""

import json
from pathlib import Path


def _finding(snapshot, *, scenario):
    path = Path(snapshot["snapshot_path"]) / "artifact.txt"
    content = path.read_text(encoding="utf-8").splitlines()
    line = content[0] if content else ""
    token = "safe" if scenario in {"blocked", "remediate"} else "needs remediation"
    return {"finding_id": "MOCK-001", "category": "correctness", "severity": "HIGH",
            "file": "artifact.txt", "start_line": 1, "end_line": 1, "evidence": line,
            "description": "Artifact content does not meet the task's safe-output rule",
            "attack_or_failure_path": f"artifact.txt contains {token!r}",
            "recommended_action": "inspect the frozen artifact and protected checks",
            "failure_claim": {"kind": "file_contains", "token": token}}


class MockAuditIntegrityAuditor:
    def __init__(self, scenario):
        self.scenario = scenario

    def audit(self, snapshot, context):
        assert context["role"] == "auditor"
        if self.scenario == "safe":
            findings = []
        else:
            findings = [_finding(snapshot, scenario=self.scenario)]
        return json.dumps({"schema_version": 2, "snapshot_id": snapshot["snapshot_id"],
                           "verdict": "BLOCKED" if findings else "SAFE", "findings": findings})

    def reassess(self, snapshot, audit, dispute_validation, context):
        assert context["role"] == "auditor" and context["snapshot_id"] == snapshot["snapshot_id"]
        outcomes = []
        for item in dispute_validation["decisions"]:
            if item["requested"] != "FALSE_POSITIVE":
                continue
            outcome = "DISAGREE" if self.scenario == "disagree" else "AGREE_FALSE_POSITIVE"
            outcomes.append({"finding_id": item["finding_id"], "outcome": outcome,
                             "auditor_evidence_sha256": item["auditor_evidence_sha256"],
                             "dispute_evidence_sha256": item["dispute_evidence_sha256"],
                             "reason": "mock reassessment bound to the frozen snapshot and validated evidence"})
        return json.dumps({"schema_version": 1, "snapshot_id": snapshot["snapshot_id"], "outcomes": outcomes})


class MockAuditIntegrityTriager:
    def __init__(self, scenario):
        self.scenario = scenario

    def triage(self, snapshot, findings, context):
        assert context["role"] == "triage"
        decisions = []
        for finding in findings:
            dispute = self.scenario in {"false_positive", "disagree"}
            reference = {"kind": "snapshot_lines", "file": finding["file"],
                         "start_line": finding["start_line"], "end_line": finding["end_line"],
                         "evidence": finding["evidence"]}
            decisions.append({"finding_id": finding["finding_id"],
                              "disposition_requested": "FALSE_POSITIVE" if dispute else "CONFIRMED",
                              "explanation": "frozen file lacks the claimed token" if dispute else "frozen file contains the claimed token",
                              "evidence_refs": [reference]})
        return json.dumps({"schema_version": 2, "snapshot_id": snapshot["snapshot_id"],
                           "decisions": decisions})
