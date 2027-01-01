"""Derive audit and oracle metrics from persisted run evidence, not actor claims."""

import json
from pathlib import Path


def _read(path):
    if not Path(path).is_file():
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def derive_metrics(run_dir, config, state, history, reason=None):
    iteration = Path(run_dir) / "iteration-001"
    audit = _read(iteration / "audit.json") or {}
    validation = _read(iteration / "audit_evidence_validation.json") or {}
    triage = _read(iteration / "triage.json") or {}
    reassessment = _read(iteration / "reassessment.json") or {}
    tests = _read(iteration / "tests_result.json") or {}
    findings = audit.get("findings", [])
    evidence = validation.get("findings", [])
    valid_ids = {x["finding_id"] for x in evidence if x["evidence_status"] == "VALID" and x["duplicate_of"] is None}
    confirmed = set()
    if state == "BLOCKED" and isinstance(reason, str):
        if reason.startswith("CONFIRMED_FINDINGS:") or reason.startswith("REASSESSMENT_CONFIRMED:"):
            confirmed = set(reason.split(":", 1)[1].split(","))
    false_positive = {x["finding_id"] for x in reassessment.get("outcomes", []) if x.get("outcome") == "AGREE_FALSE_POSITIVE"}
    protected_commands = tests.get("protected_tests", {}).get("commands", [])
    protected_total = len(config.get("protected_tests", []))
    protected_passed = sum(x.get("returncode") == 0 and not x.get("timed_out") for x in protected_commands)
    protected_failed = sum(x.get("returncode") != 0 or x.get("timed_out") for x in protected_commands)
    return {"schema_version": 1,
            "audit_protocol_errors": 1 if validation.get("status") == "INVALID_CONTRACT" else 0,
            "audit_findings_total": len(findings),
            "audit_findings_valid": len(valid_ids),
            "audit_findings_invalid_evidence": sum(x.get("evidence_status") == "INVALID_EVIDENCE" for x in evidence),
            "audit_findings_duplicates": sum(x.get("duplicate_of") is not None for x in evidence),
            "findings_confirmed": len(confirmed & valid_ids),
            "findings_false_positive": len(false_positive & valid_ids),
            "findings_unresolved": len(valid_ids - false_positive),
            "human_review_required": state == "HUMAN_REVIEW_REQUIRED",
            "protected_tests_total": protected_total,
            "protected_tests_passed": protected_passed,
            "protected_tests_failed": protected_failed,
            "protected_tests_not_run": protected_total - len(protected_commands),
            "builder_cycles": history.count("BUILDER_RUNNING"),
            "auditor_cycles": history.count("AUDITOR_RUNNING"),
            "reassessment_cycles": 1 if "outcomes" in reassessment else 0}
