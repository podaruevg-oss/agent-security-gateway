"""Strict, snapshot-bound audit evidence and dispute validation."""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from .contracts import ContractError, SEVERITIES


FINDING_FIELDS = {"finding_id", "category", "severity", "file", "start_line", "end_line",
                  "evidence", "description", "attack_or_failure_path", "recommended_action",
                  "failure_claim"}
OUTCOMES = {"AGREE_FALSE_POSITIVE", "CONFIRMED", "DISAGREE", "INSUFFICIENT_EVIDENCE"}
SHA = re.compile(r"[0-9a-f]{64}\Z")


def _object(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > 1048576:
        raise ContractError("audit result is not bounded text")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ContractError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeError) as exc:
        raise ContractError("malformed audit JSON") from exc
    if not isinstance(value, dict):
        raise ContractError("audit JSON root must be object")
    return value


def _exact(value, fields, label):
    if not isinstance(value, dict) or set(value) != fields:
        raise ContractError(f"{label} fields mismatch")


def _text(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 8192:
        raise ContractError(f"{label} must be bounded nonempty text")


def _relative(value):
    _text(value, "path")
    if "\\" in value or ":" in value or "\x00" in value:
        raise ContractError("unsafe audit path")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(p in {"", ".", ".."} for p in value.split("/")):
        raise ContractError("noncanonical audit path")
    return value


def _claim(value):
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str) or value["kind"] not in {"file_contains", "protected_test_fails"}:
        raise ContractError("unsupported failure claim")
    field = "token" if value["kind"] == "file_contains" else "test_id"
    _exact(value, {"kind", field}, "failure claim")
    _text(value[field], field)


def parse_audit_v2(raw, snapshot_id):
    data = _object(raw)
    _exact(data, {"schema_version", "snapshot_id", "verdict", "findings"}, "audit")
    if type(data["schema_version"]) is not int or data["schema_version"] != 2 or data["snapshot_id"] != snapshot_id:
        raise ContractError("audit version or snapshot mismatch")
    if not isinstance(data["verdict"], str) or data["verdict"] not in {"SAFE", "BLOCKED", "HUMAN_REVIEW_REQUIRED"} or not isinstance(data["findings"], list) or len(data["findings"]) > 100:
        raise ContractError("invalid audit verdict or finding count")
    ids = set()
    for finding in data["findings"]:
        _exact(finding, FINDING_FIELDS, "finding")
        for field in ("finding_id", "category", "file", "evidence", "description", "attack_or_failure_path", "recommended_action"):
            _text(finding[field], field)
        if not isinstance(finding["severity"], str) or finding["severity"] not in SEVERITIES or type(finding["start_line"]) is not int or type(finding["end_line"]) is not int:
            raise ContractError("invalid finding severity or lines")
        _claim(finding["failure_claim"])
        if finding["finding_id"] in ids:
            raise ContractError("duplicate finding ID")
        ids.add(finding["finding_id"])
    if data["verdict"] == "SAFE" and data["findings"]:
        raise ContractError("SAFE audit contains findings")
    if data["verdict"] == "BLOCKED" and not data["findings"]:
        raise ContractError("BLOCKED audit has no findings")
    return data


def _quoted(snapshot, relative, start, end, evidence, scope):
    _relative(relative)
    if relative not in scope:
        raise ContractError("file outside configured audit scope")
    entries = {item["file"]: item for item in snapshot["files"]}
    entry = entries.get(relative)
    if entry is None:
        raise ContractError("file absent from audited snapshot inventory")
    path = Path(snapshot["snapshot_path"]) / relative
    if path.is_symlink() or not path.is_file() or path.resolve(strict=True) != path:
        raise ContractError("unsafe audited snapshot object")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ContractError("stale audited snapshot content")
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as exc:
        raise ContractError("audited file is not UTF-8 text") from exc
    if type(start) is not int or type(end) is not int or start < 1 or end < start or end > len(lines) or end - start > 199:
        raise ContractError("line range absent from audited snapshot")
    selected = "\n".join(lines[start - 1:end])
    normalized = lambda text: " ".join(text.split())
    if not normalized(evidence) or normalized(evidence) not in normalized(selected):
        raise ContractError("quoted evidence does not match snapshot lines")
    return raw.decode("utf-8"), entry["sha256"]


def validate_audit_evidence(snapshot, audit, scope_files):
    scope = set(scope_files if scope_files is not None else (item["file"] for item in snapshot["files"]))
    for path in scope:
        _relative(path)
    seen = {}
    entries = []
    for finding in audit["findings"]:
        item = {"finding_id": finding["finding_id"], "evidence_status": "VALID", "reason": None,
                "duplicate_of": None, "evidence_fingerprint": None, "snapshot_id": snapshot["snapshot_id"]}
        try:
            _, file_hash = _quoted(snapshot, finding["file"], finding["start_line"], finding["end_line"],
                                   finding["evidence"], scope)
            basis = {"snapshot_id": snapshot["snapshot_id"], "file_sha256": file_hash,
                     "file": finding["file"].casefold(), "start_line": finding["start_line"],
                     "end_line": finding["end_line"], "category": finding["category"].casefold(),
                     "description": " ".join(finding["description"].casefold().split()),
                     "evidence": " ".join(finding["evidence"].casefold().split()),
                     "attack_or_failure_path": " ".join(finding["attack_or_failure_path"].casefold().split()),
                     "failure_claim": finding["failure_claim"]}
            fingerprint = hashlib.sha256(json.dumps(basis, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            item["evidence_fingerprint"] = fingerprint
            if fingerprint in seen:
                item["duplicate_of"] = seen[fingerprint]
            else:
                seen[fingerprint] = finding["finding_id"]
        except (ContractError, OSError, ValueError) as exc:
            item["evidence_status"] = "INVALID_EVIDENCE"
            item["reason"] = str(exc)
        entries.append(item)
    return {"schema_version": 1, "snapshot_id": snapshot["snapshot_id"], "findings": entries,
            "valid": sum(x["evidence_status"] == "VALID" and x["duplicate_of"] is None for x in entries),
            "invalid_evidence": sum(x["evidence_status"] == "INVALID_EVIDENCE" for x in entries),
            "duplicates": sum(x["duplicate_of"] is not None for x in entries)}


def parse_disputes(raw, snapshot_id, finding_ids):
    data = _object(raw)
    _exact(data, {"schema_version", "snapshot_id", "decisions"}, "dispute")
    if data["schema_version"] != 2 or data["snapshot_id"] != snapshot_id or not isinstance(data["decisions"], list):
        raise ContractError("dispute version or snapshot mismatch")
    seen = set()
    for decision in data["decisions"]:
        _exact(decision, {"finding_id", "disposition_requested", "explanation", "evidence_refs"}, "dispute decision")
        _text(decision["finding_id"], "finding_id")
        _text(decision["explanation"], "explanation")
        if decision["finding_id"] in seen or not isinstance(decision["disposition_requested"], str) or decision["disposition_requested"] not in {"FALSE_POSITIVE", "CONFIRMED", "HUMAN_REVIEW_REQUIRED"}:
            raise ContractError("duplicate or invalid dispute decision")
        seen.add(decision["finding_id"])
        if not isinstance(decision["evidence_refs"], list) or len(decision["evidence_refs"]) > 20:
            raise ContractError("invalid dispute evidence references")
        if decision["disposition_requested"] == "FALSE_POSITIVE" and not decision["evidence_refs"]:
            raise ContractError("false-positive dispute lacks evidence references")
        for ref in decision["evidence_refs"]:
            if not isinstance(ref, dict) or not isinstance(ref.get("kind"), str) or ref["kind"] not in {"snapshot_lines", "protected_test_result", "harness_artifact"}:
                raise ContractError("unsupported dispute evidence reference")
            fields = ({"kind", "file", "start_line", "end_line", "evidence"} if ref["kind"] == "snapshot_lines" else
                      {"kind", "test_id"} if ref["kind"] == "protected_test_result" else {"kind", "artifact", "sha256"})
            _exact(ref, fields, "dispute evidence reference")
            if ref["kind"] == "snapshot_lines":
                _text(ref["file"], "reference file")
                _text(ref["evidence"], "reference evidence")
                if type(ref["start_line"]) is not int or type(ref["end_line"]) is not int:
                    raise ContractError("reference lines must be integers")
            elif ref["kind"] == "protected_test_result":
                _text(ref["test_id"], "protected test ID")
            elif not isinstance(ref["artifact"], str) or ref["artifact"] not in {"tests_result.json", "post_edit_attestation.json"} or not isinstance(ref["sha256"], str) or not SHA.fullmatch(ref["sha256"]):
                raise ContractError("invalid Harness artifact reference")
    if seen != set(finding_ids):
        raise ContractError("dispute decisions do not match actionable findings")
    return data


def validate_disputes(snapshot, audit, validation, disputes, scope_files, tests, iteration_dir, protected_ids):
    scope = set(scope_files if scope_files is not None else (item["file"] for item in snapshot["files"]))
    findings = {item["finding_id"]: item for item in audit["findings"]}
    valid = {x["finding_id"]: x for x in validation["findings"] if x["evidence_status"] == "VALID" and x["duplicate_of"] is None}
    commands = {x["id"]: x for x in tests.get("protected_tests", {}).get("commands", [])}
    entries = []
    for decision in disputes["decisions"]:
        finding = findings[decision["finding_id"]]
        auditor_entry = valid.get(decision["finding_id"])
        if auditor_entry is None:
            raise ContractError("dispute targets invalid or duplicate finding")
        reasons = []
        refs_valid = True
        contradicts = False
        for ref in decision["evidence_refs"]:
            try:
                if ref["kind"] == "snapshot_lines":
                    content, _ = _quoted(snapshot, ref["file"], ref["start_line"], ref["end_line"], ref["evidence"], scope)
                    claim = finding["failure_claim"]
                    if claim["kind"] == "file_contains" and ref["file"] == finding["file"] and claim["token"] not in content:
                        contradicts = True
                elif ref["kind"] == "protected_test_result":
                    command = commands.get(ref["test_id"])
                    if ref["test_id"] not in protected_ids or command is None:
                        raise ContractError("protected test result is unavailable")
                    if (finding["failure_claim"]["kind"] == "protected_test_fails" and
                            finding["failure_claim"]["test_id"] == ref["test_id"] and
                            command["returncode"] == 0 and not command["timed_out"]):
                        contradicts = True
                else:
                    if ref["artifact"] not in {"tests_result.json", "post_edit_attestation.json"} or not isinstance(ref["sha256"], str) or not SHA.fullmatch(ref["sha256"]):
                        raise ContractError("unsupported Harness artifact reference")
                    raw = (Path(iteration_dir) / ref["artifact"]).read_bytes()
                    if hashlib.sha256(raw).hexdigest() != ref["sha256"]:
                        raise ContractError("Harness artifact hash mismatch")
            except (ContractError, OSError, ValueError, KeyError) as exc:
                refs_valid = False
                reasons.append(str(exc))
        supported = decision["disposition_requested"] == "FALSE_POSITIVE" and refs_valid and contradicts
        fingerprint = hashlib.sha256(json.dumps(decision, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        entries.append({"finding_id": decision["finding_id"], "requested": decision["disposition_requested"],
                        "references_valid": refs_valid, "contradicts_failure_claim": contradicts,
                        "supported_false_positive": supported, "reason": "; ".join(reasons) if reasons else
                        (None if supported or decision["disposition_requested"] != "FALSE_POSITIVE" else "no deterministic contradiction of failure claim"),
                        "dispute_evidence_sha256": fingerprint,
                        "auditor_evidence_sha256": auditor_entry["evidence_fingerprint"]})
    return {"schema_version": 1, "snapshot_id": snapshot["snapshot_id"], "decisions": entries}


def parse_reassessment(raw, snapshot_id, dispute_validation):
    data = _object(raw)
    _exact(data, {"schema_version", "snapshot_id", "outcomes"}, "reassessment")
    if data["schema_version"] != 1 or data["snapshot_id"] != snapshot_id or not isinstance(data["outcomes"], list):
        raise ContractError("reassessment version or snapshot mismatch")
    expected = {x["finding_id"]: x for x in dispute_validation["decisions"] if x["requested"] == "FALSE_POSITIVE"}
    seen = set()
    for item in data["outcomes"]:
        _exact(item, {"finding_id", "outcome", "auditor_evidence_sha256", "dispute_evidence_sha256", "reason"}, "reassessment outcome")
        _text(item["finding_id"], "reassessment finding ID")
        _text(item["reason"], "reassessment reason")
        if any(not isinstance(item[key], str) or not SHA.fullmatch(item[key]) for key in
               ("auditor_evidence_sha256", "dispute_evidence_sha256")):
            raise ContractError("reassessment evidence hash invalid")
        fid = item["finding_id"]
        if fid in seen or fid not in expected or not isinstance(item["outcome"], str) or item["outcome"] not in OUTCOMES:
            raise ContractError("unknown or duplicate reassessment outcome")
        seen.add(fid)
        prior = expected[fid]
        if item["auditor_evidence_sha256"] != prior["auditor_evidence_sha256"] or item["dispute_evidence_sha256"] != prior["dispute_evidence_sha256"]:
            raise ContractError("reassessment evidence binding mismatch")
        if item["outcome"] == "AGREE_FALSE_POSITIVE" and not prior["supported_false_positive"]:
            raise ContractError("unsupported false-positive closure")
    if seen != set(expected):
        raise ContractError("reassessment does not cover all disputes")
    return data
