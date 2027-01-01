"""Strict parsing for untrusted auditor and builder JSON."""

import json


class ContractError(ValueError):
    pass


SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
VERDICTS = {"SAFE", "BLOCKED", "HUMAN_REVIEW_REQUIRED"}
CLASSIFICATIONS = {"CONFIRMED", "PARTIALLY_CONFIRMED", "FALSE_POSITIVE",
                   "NEEDS_LIVE_EVIDENCE", "HUMAN_REVIEW_REQUIRED"}
FINDING_FIELDS = {"id", "severity", "category", "file", "location", "description",
                  "attack_or_failure_path", "evidence", "verification_method",
                  "blocks_current_task", "remediation_direction"}


def _object(raw):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ContractError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique_pairs)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ContractError("malformed JSON") from exc
    if not isinstance(value, dict):
        raise ContractError("JSON root must be object")
    return value


def _exact(value, keys, label):
    if set(value) != keys:
        raise ContractError(f"{label} fields mismatch: {sorted(set(value) ^ keys)}")


def _text(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{label} must be nonempty string")


def parse_audit(raw, snapshot_id):
    data = _object(raw)
    _exact(data, {"schema_version", "snapshot_id", "verdict", "findings"}, "audit")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ContractError("unknown audit schema version")
    if data["snapshot_id"] != snapshot_id:
        raise ContractError("audit refers to different snapshot")
    if not isinstance(data["verdict"], str) or data["verdict"] not in VERDICTS or not isinstance(data["findings"], list):
        raise ContractError("invalid audit verdict/findings")
    ids = set()
    for finding in data["findings"]:
        if not isinstance(finding, dict):
            raise ContractError("finding must be object")
        _exact(finding, FINDING_FIELDS, "finding")
        for field in FINDING_FIELDS - {"blocks_current_task"}:
            _text(finding[field], field)
        if finding["severity"] not in SEVERITIES or type(finding["blocks_current_task"]) is not bool:
            raise ContractError("invalid severity or block flag")
        if finding["id"] in ids:
            raise ContractError("duplicate finding ID")
        ids.add(finding["id"])
    if data["verdict"] == "SAFE" and any(f["blocks_current_task"] for f in data["findings"]):
        raise ContractError("SAFE verdict has blocking findings")
    if data["verdict"] == "BLOCKED" and not any(f["blocks_current_task"] for f in data["findings"]):
        raise ContractError("BLOCKED verdict lacks blocking finding")
    return data


def parse_triage(raw, snapshot_id, findings):
    data = _object(raw)
    _exact(data, {"schema_version", "snapshot_id", "decisions"}, "triage")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1 or data["snapshot_id"] != snapshot_id:
        raise ContractError("unknown triage version or wrong snapshot")
    if not isinstance(data["decisions"], list):
        raise ContractError("decisions must be list")
    expected = {f["id"] for f in findings}
    seen = set()
    for item in data["decisions"]:
        if not isinstance(item, dict):
            raise ContractError("decision must be object")
        _exact(item, {"finding_id", "classification", "evidence"}, "decision")
        _text(item["finding_id"], "finding_id")
        if item["finding_id"] in seen or not isinstance(item["classification"], str) or item["classification"] not in CLASSIFICATIONS:
            raise ContractError("duplicate decision or invalid classification")
        seen.add(item["finding_id"])
        evidence = item["evidence"]
        if not isinstance(evidence, dict):
            raise ContractError("decision evidence must be object")
        if item["classification"] == "FALSE_POSITIVE":
            for field in ("file", "location", "reason"):
                _text(evidence.get(field), field)
            if ("test" in evidence) != ("test_result" in evidence):
                raise ContractError("test and test_result must occur together")
            if "test" in evidence:
                for field in ("test", "test_result", "what_the_test_proves"):
                    _text(evidence.get(field), field)
    if seen != expected:
        raise ContractError("triage must classify every finding exactly once")
    return data
