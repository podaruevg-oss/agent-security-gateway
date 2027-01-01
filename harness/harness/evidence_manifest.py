"""Terminal, content-addressed inventory of run evidence (not a signature)."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat


MANIFEST_NAME = "evidence_manifest.json"
TERMINAL = {"SAFE", "BLOCKED", "HUMAN_REVIEW_REQUIRED", "LIMIT_REACHED", "ERROR"}
CORE = ("config.json", "task.json", "run.json", "final.json", "checkpoint.json")
ITERATION = ("builder_source_context.json", "builder_prompt.md", "builder_model_result.json",
             "builder_result.json", "builder_pre_apply_attestation.json", "proposal_validation.json",
             "trusted_apply.json", "post_edit_attestation.json", "tests_result.json", "snapshot.json",
             "audit.json", "triage.json", "reassessment.json", "builder_task.json")


class ManifestError(ValueError):
    pass


def _entry(relative):
    if not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative:
        raise ManifestError("invalid manifest path")
    path = PurePosixPath(relative)
    if path.is_absolute() or path.as_posix() != relative or any(p in {"", ".", ".."} for p in relative.split("/")):
        raise ManifestError("noncanonical manifest path")
    return relative


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _check_unique(relative_paths):
    seen = set()
    for value in relative_paths:
        relative = _entry(value)
        key = relative.casefold()
        if key in seen:
            raise ManifestError(f"duplicate normalized evidence path: {relative}")
        seen.add(key)


def _scan(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ManifestError("run evidence root is not a directory")
    found = {}
    seen = set()

    def visit(directory):
        for item in sorted(os.scandir(directory), key=lambda x: x.name):
            path = Path(item.path)
            relative = _entry(path.relative_to(root).as_posix())
            info = path.lstat()
            if _reparse(info) or (hasattr(path, "is_junction") and path.is_junction()):
                raise ManifestError(f"reparse evidence entry: {relative}")
            key = relative.casefold()
            if key in seen:
                raise ManifestError(f"duplicate normalized evidence path: {relative}")
            seen.add(key)
            if stat.S_ISDIR(info.st_mode):
                visit(path)
            elif stat.S_ISREG(info.st_mode) and relative != MANIFEST_NAME:
                raw = path.read_bytes()
                after = path.stat()
                if (info.st_ino, info.st_size, info.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
                    raise ManifestError(f"evidence changed during hashing: {relative}")
                found[relative] = {"path": relative, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            elif not stat.S_ISREG(info.st_mode):
                raise ManifestError(f"unsupported evidence entry: {relative}")
    visit(root)
    _check_unique(found)
    return [found[key] for key in sorted(found)]


def _expected(run_dir, mode, state, history):
    expected = set(CORE)
    if mode == "fixture_execution":
        expected.add("metrics.json")
        expected.update(f"iteration-001/{name}" for name in ITERATION if name != "reassessment.json")
    elif mode == "repository_dry_run":
        expected.add("metrics.json")
        expected.update(f"iteration-001/{name}" for name in
                        ("builder_result.json", "tests_result.json", "snapshot.json", "audit.json", "triage.json"))
    elif mode == "mock":
        expected.update(f"iteration-001/{name}" for name in
                        ("builder_result.json", "tests_result.json", "snapshot.json", "audit.json", "triage.json"))
    else:
        raise ManifestError("unknown run mode")
    if state == "SAFE" and "TRIAGE_RUNNING" in history:
        expected.add("iteration-001/reassessment.json")
    if mode in {"fixture_execution", "repository_dry_run"} and "AUDITOR_RUNNING" in history:
        expected.add("iteration-001/audit_evidence_validation.json")
        config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        if config.get("auditor_backend") == "claude_read_only":
            expected.add("iteration-001/claude_adapter_result.json")
            if state == "SAFE" or (run_dir / "iteration-001" / "claude_request.json").exists():
                expected.update("iteration-001/" + name for name in
                                ("claude_request.json", "claude_process_result.json", "claude_version.json",
                                 "claude_model_attestation.json", "claude_stdout.txt", "claude_stderr.txt"))
            if state == "SAFE" or (run_dir / "iteration-001" / "claude_outer_result.json").exists():
                expected.add("iteration-001/claude_outer_result.json")
            if state == "SAFE" or (run_dir / "iteration-001" / "claude_structured_output.json").exists():
                expected.add("iteration-001/claude_structured_output.json")
    if mode in {"fixture_execution", "repository_dry_run"} and "TRIAGE_RUNNING" in history:
        expected.add("iteration-001/dispute_validation.json")
    if mode in {"fixture_execution", "repository_dry_run"} and state == "HUMAN_REVIEW_REQUIRED":
        expected.add("iteration-001/human_review.json")
    snapshot_path = run_dir / "iteration-001" / "snapshot.json"
    issues = []
    if snapshot_path.is_file():
        try:
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            if isinstance(snapshot, dict) and isinstance(snapshot.get("files"), list):
                payload_paths = []
                for item in snapshot["files"]:
                    if not isinstance(item, dict) or not isinstance(item.get("file"), str):
                        raise ManifestError("invalid snapshot file entry")
                    payload_paths.append(_entry("iteration-001/snapshot/" + item["file"]))
                _check_unique(payload_paths)
                expected.update(payload_paths)
            elif isinstance(snapshot, dict) and snapshot.get("status") == "skipped":
                pass
            else:
                issues.append("snapshot metadata lacks a file inventory")
        except (OSError, ValueError, UnicodeError) as exc:
            issues.append(f"snapshot metadata invalid: {type(exc).__name__}: {exc}")
    _check_unique(expected)
    return sorted(expected), issues


def create_manifest(run_dir):
    root = Path(run_dir).resolve(strict=True)
    final = json.loads((root / "final.json").read_text(encoding="utf-8"))
    run = json.loads((root / "run.json").read_text(encoding="utf-8"))
    if final.get("state") not in TERMINAL or run.get("state") != final["state"]:
        raise ManifestError("manifest requires a consistent terminal run")
    files = _scan(root)
    expected, issues = _expected(root, run.get("mode"), final["state"], run.get("history", []))
    found = {entry["path"] for entry in files}
    missing = [path for path in expected if path not in found]
    return {"schema_version": 1, "run_id": final["run_id"], "terminal_state": final["state"],
            "status": "complete" if not missing and not issues else "incomplete",
            "files": files, "expected": [{"path": path, "status": "present" if path in found else "missing"}
                                     for path in expected],
            "missing": missing, "issues": issues,
            "not_required": (["iteration-001/reassessment.json"] if "iteration-001/reassessment.json" not in expected else [])}


def verify_manifest(run_dir):
    root = Path(run_dir).resolve(strict=True)
    saved = json.loads((root / MANIFEST_NAME).read_text(encoding="utf-8"))
    current = create_manifest(root)
    if saved != current or saved["status"] != "complete":
        raise ManifestError("run evidence missing, changed, or incomplete")
    return True
