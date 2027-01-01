"""Read-only repository dry run with checkpointed, fail-closed resume."""

import hashlib
import json
from pathlib import Path
import uuid
import time
from datetime import datetime, timezone

from adapters.mock_audit_integrity import MockAuditIntegrityAuditor, MockAuditIntegrityTriager
from adapters.claude_cli import ClaudeCLI
from .config import config_identity
from .audit_integrity import (parse_audit_v2, parse_disputes, parse_reassessment,
                              validate_audit_evidence, validate_disputes)
from .contracts import ContractError
from .evidence_manifest import MANIFEST_NAME, ManifestError, create_manifest, verify_manifest
from .orchestrator import invocation, write_json
from .process_runner import run_test_groups
from .run_metrics import derive_metrics
from .snapshot import freeze_repository, verify_repository
from .snapshot import SnapshotChanged
from .state import State, StateMachine
from .workspace_lock import WorkspaceLock, FREEZE, AUDITOR


class ResumeError(ValueError):
    pass


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _repository_identity(path):
    root = Path(path).resolve(strict=True)
    info = root.stat()
    return {"path": str(root), "device": info.st_dev, "inode": info.st_ino}


class RepositoryRun:
    def __init__(self, config, auditor=None, triager=None, run_id=None):
        if config["mode"] not in {"repository_dry_run", "fixture_execution"} or (config["mode"] == "repository_dry_run" and config["builder_enabled"]):
            raise ValueError("invalid repository run mode")
        self.config = config
        self.auditor = auditor or MockAuditIntegrityAuditor(config["scenario"])
        self.triager = triager or MockAuditIntegrityTriager(config["scenario"])
        self.run_id = run_id or uuid.uuid4().hex
        if not self.run_id.isalnum():
            raise ValueError("invalid run ID")
        self.run_dir = Path(config["runs_dir"]) / self.run_id
        self.machine = StateMachine()
        self.iteration = 0
        self.reason = None
        self.repository_identity = _repository_identity(config["repository_path"])
        self.started = time.monotonic()
        self.created_utc = datetime.now(timezone.utc).isoformat()

    def _runtime_exceeded(self):
        return time.monotonic() - self.started >= self.config["limits"]["MAX_RUNTIME"]

    def _record(self):
        write_json(self.run_dir / "run.json", {"schema_version": 2, "run_id": self.run_id,
                   "task_id": self.config["task"]["id"], "mode": self.config["mode"],
                   "state": self.machine.state.value, "history": self.machine.history,
                   "iteration": self.iteration, "reason": self.reason,
                   "created_utc": self.created_utc,
                   "config_identity": config_identity(self.config),
                   "repository_identity": self.repository_identity})
        self._checkpoint()

    def _checkpoint(self):
        files = {}
        for path in sorted(self.run_dir.rglob("*.json")):
            if path.name in {"checkpoint.json", MANIFEST_NAME}:
                continue
            files[path.relative_to(self.run_dir).as_posix()] = _digest(path)
        write_json(self.run_dir / "checkpoint.json", {"schema_version": 1, "files": files})

    def _move(self, state, reason=None):
        self.machine.move(state)
        if reason is not None:
            self.reason = reason
        self._record()

    def _final(self):
        write_json(self.run_dir / "metrics.json", derive_metrics(
            self.run_dir, self.config, self.machine.state.value, self.machine.history, self.reason))
        write_json(self.run_dir / "final.json", {"run_id": self.run_id,
                   "state": self.machine.state.value, "reason": self.reason,
                   "iterations": self.iteration, "metrics_path": "metrics.json"})
        self._checkpoint()
        manifest = create_manifest(self.run_dir)
        write_json(self.run_dir / MANIFEST_NAME, manifest)
        if self.machine.state == State.SAFE and manifest["status"] != "complete":
            raise ManifestError("SAFE run lacks complete terminal evidence")

    def _lock(self):
        return WorkspaceLock(self.run_dir / "workspace.lock", self.run_id, self.iteration)

    def start(self, *, stop_after_snapshot=False):
        self.run_dir.mkdir(parents=True, exist_ok=False)
        write_json(self.run_dir / "config.json", self.config)
        write_json(self.run_dir / "task.json", self.config["task"])
        self._record()
        try:
            self._prepare()
            if self.machine.state == State.SNAPSHOT_READY and not stop_after_snapshot:
                self._audit()
        except Exception as exc:
            if self.machine.can_move(State.ERROR):
                self._move(State.ERROR, f"{type(exc).__name__}: {exc}")
            else:
                self.reason = f"{type(exc).__name__}: {exc}"
                self._record()
        if self.machine.state != State.SNAPSHOT_READY or not stop_after_snapshot:
            self._final()
        return self.machine.state

    def _prepare(self):
        self.iteration = 1
        directory = self.run_dir / "iteration-001"
        directory.mkdir()
        self._move(State.TESTS_RUNNING)
        lock = self._lock()
        lock.acquire(FREEZE)
        write_json(directory / "builder_result.json", {"status": "skipped", "reason": "real builder disabled"})
        snapshot = freeze_repository(self.config["repository_path"], directory / "snapshot",
                                     self.config["task"]["id"], self.iteration,
                                     self.config["snapshot_include"], self.config["snapshot_exclude"])
        write_json(directory / "snapshot.json", snapshot)
        results = run_test_groups(self.config["test_commands"], self.config["protected_tests"],
                                  self.config["repository_path"], snapshot["snapshot_path"])
        write_json(directory / "tests_result.json", results)
        verify_repository(snapshot)
        lock.release(FREEZE)
        if self._runtime_exceeded():
            write_json(directory / "audit.json", {"status": "skipped", "reason": "runtime limit"})
            write_json(directory / "triage.json", {"status": "skipped", "reason": "runtime limit"})
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
            return
        if not results["passed"]:
            self._move(State.TESTS_FAILED, "configured test command failed")
            write_json(directory / "audit.json", {"status": "skipped", "reason": "tests failed"})
            write_json(directory / "triage.json", {"status": "skipped", "reason": "tests failed"})
            self._move(State.BLOCKED)
            return
        self._move(State.SNAPSHOT_READY)
        if self._runtime_exceeded():
            write_json(directory / "audit.json", {"status": "skipped", "reason": "runtime limit"})
            write_json(directory / "triage.json", {"status": "skipped", "reason": "runtime limit"})
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")

    def _audit(self):
        self.machine.require(State.SNAPSHOT_READY)
        directory = self.run_dir / "iteration-001"
        if self._runtime_exceeded():
            write_json(directory / "audit.json", {"status": "skipped", "reason": "runtime limit"})
            write_json(directory / "triage.json", {"status": "skipped", "reason": "runtime limit"})
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
            return
        snapshot = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
        verify_repository(snapshot)
        if not self.config["auditor_enabled"]:
            write_json(directory / "audit.json", {"status": "skipped", "reason": "auditor disabled"})
            write_json(directory / "triage.json", {"status": "skipped", "reason": "auditor disabled"})
            self._move(State.BLOCKED, "AUDITOR_DISABLED")
            return
        lock = self._lock()
        lock.acquire(FREEZE)
        lock.transition(FREEZE, AUDITOR)
        self._move(State.AUDITOR_RUNNING)
        view = {"snapshot_id": snapshot["snapshot_id"], "snapshot_path": snapshot["snapshot_path"],
                "task_id": snapshot["task_id"], "iteration": snapshot["iteration"], "files": snapshot["files"]}
        real_claude = isinstance(self.auditor, ClaudeCLI) and self.auditor.mode == "READ_ONLY_AUDIT"
        if real_claude:
            result = self.auditor.audit_snapshot(
                snapshot=snapshot, run_dir=self.run_dir, lock=lock,
                task=self.config["task"]["description"], scope=self.config.get("audit_scope_files"),
                timeout=self.config.get("claude_timeout", 120))
            if result["classification"] != "SUCCESS":
                classification = result["classification"]
                cleanup_uncertain = bool(result["process"] and result["process"].get("timed_out") and
                                         result["process"].get("cleanup", {}).get("succeeded") is False)
                for name in ("audit.json", "triage.json", "audit_evidence_validation.json"):
                    write_json(directory / name, {"status": "skipped", "reason": classification})
                if cleanup_uncertain:
                    # A possibly live child must not lose the ownership marker.
                    self._move(State.LIMIT_REACHED, "CLAUDE_TIMEOUT_CLEANUP_UNCERTAIN")
                elif classification == "PERMISSION_DENIED":
                    self._move(State.AUDIT_DONE)
                    self._human_review(directory, lock, "AUDITOR_PERMISSION_DENIED", [])
                elif classification == "TIMEOUT":
                    lock.release(AUDITOR)
                    self._move(State.LIMIT_REACHED, "CLAUDE_TIMEOUT")
                else:
                    lock.release(AUDITOR)
                    self._move(State.BLOCKED, "CLAUDE_" + classification)
                return
            raw = json.dumps(result["audit"], ensure_ascii=False)
        else:
            raw = self.auditor.audit(view, invocation(self.config["task"]["id"], snapshot["snapshot_id"], "auditor", "audit_integrity.schema.json"))
        try:
            audit = parse_audit_v2(raw, snapshot["snapshot_id"])
        except ContractError as exc:
            write_json(directory / "audit_evidence_validation.json", {
                "schema_version": 1, "snapshot_id": snapshot["snapshot_id"],
                "status": "INVALID_CONTRACT", "reason": str(exc), "findings": []})
            raise
        verify_repository(snapshot)
        write_json(directory / "audit.json", audit)
        validation = validate_audit_evidence(snapshot, audit, self.config.get("audit_scope_files"))
        write_json(directory / "audit_evidence_validation.json", validation)
        if self._runtime_exceeded():
            write_json(directory / "triage.json", {"status": "skipped", "reason": "runtime limit"})
            lock.release(AUDITOR)
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
            return
        self._move(State.AUDIT_DONE)
        if validation["invalid_evidence"]:
            ids = [item["finding_id"] for item in validation["findings"] if item["evidence_status"] == "INVALID_EVIDENCE"]
            write_json(directory / "triage.json", {"status": "skipped", "reason": "auditor evidence invalid"})
            self._human_review(directory, lock, "AUDITOR_INVALID_EVIDENCE", ids)
            return
        if real_claude and audit["findings"]:
            write_json(directory / "triage.json", {"status": "skipped", "reason": "real auditor findings require a separate trusted triage gate"})
            self._human_review(directory, lock, "REAL_AUDITOR_FINDINGS_REQUIRE_TRIAGE",
                               [item["finding_id"] for item in audit["findings"]])
            return
        if audit["findings"] and self.config["limits"]["MAX_REPEATED_FINDING"] == 1:
            write_json(directory / "triage.json", {"status": "skipped", "reason": "repeated finding limit"})
            lock.release(AUDITOR)
            self._move(State.LIMIT_REACHED, "MAX_REPEATED_FINDING")
            return
        if audit["verdict"] == "SAFE" and not audit["findings"]:
            write_json(directory / "triage.json", {"status": "skipped", "reason": "no findings"})
            lock.release(AUDITOR)
            self._move(State.SAFE)
            return
        if audit["verdict"] == "HUMAN_REVIEW_REQUIRED":
            write_json(directory / "triage.json", {"status": "skipped", "reason": "auditor requested human review"})
            self._human_review(directory, lock, "AUDITOR_REQUESTED_REVIEW",
                               [item["finding_id"] for item in audit["findings"]])
            return
        self._move(State.TRIAGE_RUNNING)
        actionable_ids = {item["finding_id"] for item in validation["findings"] if item["duplicate_of"] is None}
        actionable = [item for item in audit["findings"] if item["finding_id"] in actionable_ids]
        triage = parse_disputes(
            self.triager.triage(view, actionable, invocation(self.config["task"]["id"], snapshot["snapshot_id"], "triage", "dispute.schema.json")),
            snapshot["snapshot_id"], actionable_ids)
        verify_repository(snapshot)
        write_json(directory / "triage.json", triage)
        tests = json.loads((directory / "tests_result.json").read_text(encoding="utf-8"))
        dispute_validation = validate_disputes(
            snapshot, audit, validation, triage, self.config.get("audit_scope_files"), tests, directory,
            {item["id"] for item in self.config["protected_tests"]})
        write_json(directory / "dispute_validation.json", dispute_validation)
        if self._runtime_exceeded():
            lock.release(AUDITOR)
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
            return
        unsupported = [item["finding_id"] for item in dispute_validation["decisions"]
                       if not item["references_valid"] or (item["requested"] == "FALSE_POSITIVE" and not item["supported_false_positive"])]
        if unsupported:
            self._human_review(directory, lock, "UNSUPPORTED_FALSE_POSITIVE_DISPUTE", unsupported)
            return
        confirmed = [item["finding_id"] for item in dispute_validation["decisions"] if item["requested"] == "CONFIRMED"]
        if confirmed:
            lock.release(AUDITOR)
            self._move(State.BLOCKED, "CONFIRMED_FINDINGS:" + ",".join(sorted(confirmed)))
            return
        requested_review = [item["finding_id"] for item in dispute_validation["decisions"]
                            if item["requested"] == "HUMAN_REVIEW_REQUIRED"]
        if requested_review:
            self._human_review(directory, lock, "TRIAGE_REQUESTED_REVIEW", requested_review)
            return
        if self.config["limits"]["MAX_AUDITOR_REASSESSMENTS"] >= 1:
            again = parse_reassessment(
                self.auditor.reassess(view, audit, dispute_validation,
                                      invocation(self.config["task"]["id"], snapshot["snapshot_id"], "auditor", "reassessment.schema.json")),
                snapshot["snapshot_id"], dispute_validation)
            verify_repository(snapshot)
            write_json(directory / "reassessment.json", again)
            lock.release(AUDITOR)
            if self._runtime_exceeded():
                self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
                return
            outcomes = {item["outcome"] for item in again["outcomes"]}
            if outcomes == {"AGREE_FALSE_POSITIVE"}:
                self._move(State.SAFE)
            elif "CONFIRMED" in outcomes:
                self._move(State.BLOCKED, "REASSESSMENT_CONFIRMED:" + ",".join(sorted(
                    item["finding_id"] for item in again["outcomes"] if item["outcome"] == "CONFIRMED")))
            else:
                ids = [item["finding_id"] for item in again["outcomes"] if item["outcome"] in {"DISAGREE", "INSUFFICIENT_EVIDENCE"}]
                write_json(directory / "human_review.json", {"reason": "UNRESOLVED_MODEL_DISAGREEMENT", "finding_ids": sorted(ids)})
                self._move(State.HUMAN_REVIEW_REQUIRED, "UNRESOLVED_MODEL_DISAGREEMENT:" + ",".join(sorted(ids)))
            return
        self._human_review(directory, lock, "REASSESSMENT_LIMIT", list(actionable_ids))

    def _human_review(self, directory, lock, reason, finding_ids):
        ids = sorted(set(finding_ids))
        write_json(directory / "human_review.json", {"reason": reason, "finding_ids": ids})
        lock.release(AUDITOR)
        self._move(State.HUMAN_REVIEW_REQUIRED, reason + (":" + ",".join(ids) if ids else ""))

    def resume(self):
        try:
            self._validate_resume()
        except ResumeError:
            raise
        except (OSError, ValueError, KeyError, TypeError, SnapshotChanged) as exc:
            raise ResumeError(f"resume validation failed: {type(exc).__name__}: {exc}") from exc
        if self.machine.state == State.SNAPSHOT_READY:
            try:
                self._audit()
            except Exception as exc:
                if self.machine.can_move(State.ERROR):
                    self._move(State.ERROR, f"{type(exc).__name__}: {exc}")
                else:
                    raise
            self._final()
        return self.machine.state

    def _validate_resume(self):
        run_dir = self.run_dir.resolve(strict=True)
        if not run_dir.is_relative_to(Path(self.config["runs_dir"]).resolve(strict=True)) or (run_dir / "workspace.lock").exists():
            raise ResumeError("run path or lock is unsafe")
        checkpoint = json.loads((run_dir / "checkpoint.json").read_text(encoding="utf-8"))
        if checkpoint.get("schema_version") != 1 or not isinstance(checkpoint.get("files"), dict):
            raise ResumeError("incompatible checkpoint schema")
        actual = {p.relative_to(run_dir).as_posix(): _digest(p) for p in run_dir.rglob("*.json") if p.name not in {"checkpoint.json", MANIFEST_NAME}}
        if actual != checkpoint["files"]:
            raise ResumeError("run artifacts changed or are missing")
        saved_config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        if saved_config != self.config or run.get("schema_version") != 2 or run.get("config_identity") != config_identity(self.config):
            raise ResumeError("config identity or run schema mismatch")
        if run.get("repository_identity") != self.repository_identity or run.get("run_id") != self.run_id or run.get("task_id") != self.config["task"]["id"] or run.get("mode") != "repository_dry_run":
            raise ResumeError("repository or run identity mismatch")
        try:
            created = datetime.fromisoformat(run["created_utc"])
            if created.tzinfo is None:
                raise ValueError("naive timestamp")
            elapsed = (datetime.now(timezone.utc) - created).total_seconds()
            if elapsed < 0:
                raise ValueError("future timestamp")
        except (KeyError, TypeError, ValueError) as exc:
            raise ResumeError("invalid run creation time") from exc
        history = run.get("history")
        if not isinstance(history, list) or not history or history[0] != "IDLE":
            raise ResumeError("invalid state history")
        machine = StateMachine()
        try:
            for value in history[1:]:
                machine.move(State(value))
        except (ValueError, TypeError) as exc:
            raise ResumeError("invalid state history") from exc
        if run.get("state") != machine.state.value or type(run.get("iteration")) is not int or run["iteration"] != 1:
            raise ResumeError("inconsistent state or iteration")
        directory = run_dir / "iteration-001"
        for name in ("builder_result.json", "tests_result.json", "snapshot.json"):
            if not (directory / name).is_file():
                raise ResumeError(f"missing {name}")
        snapshot = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
        if snapshot.get("iteration") != 1 or snapshot.get("task_id") != self.config["task"]["id"] or snapshot.get("source_repository") != self.config["repository_path"] or snapshot.get("snapshot_path") != str((directory / "snapshot").resolve()):
            raise ResumeError("snapshot metadata mismatch")
        verify_repository(snapshot)
        tests = json.loads((directory / "tests_result.json").read_text(encoding="utf-8"))
        if not isinstance(tests, dict) or type(tests.get("passed")) is not bool or not isinstance(tests.get("commands"), list):
            raise ResumeError("invalid test results")
        if machine.state == State.SNAPSHOT_READY:
            if not tests.get("passed") or (directory / "audit.json").exists() or (run_dir / "final.json").exists():
                raise ResumeError("snapshot checkpoint is inconsistent")
        elif machine.state in {State.SAFE, State.BLOCKED, State.HUMAN_REVIEW_REQUIRED, State.LIMIT_REACHED}:
            if not (run_dir / "final.json").is_file() or not (directory / "audit.json").is_file() or not (directory / "triage.json").is_file():
                raise ResumeError("terminal artifacts are incomplete")
            final = json.loads((run_dir / "final.json").read_text(encoding="utf-8"))
            if final.get("state") != machine.state.value or final.get("run_id") != self.run_id or final.get("iterations") != 1:
                raise ResumeError("final state mismatch")
            verify_manifest(run_dir)
            audit = json.loads((directory / "audit.json").read_text(encoding="utf-8"))
            if machine.state in {State.SAFE, State.HUMAN_REVIEW_REQUIRED}:
                if not tests["passed"]:
                    raise ResumeError("successful audit state with failed tests")
                parsed_audit = parse_audit_v2(json.dumps(audit), snapshot["snapshot_id"])
                validation = validate_audit_evidence(snapshot, parsed_audit, self.config.get("audit_scope_files"))
                saved_validation = json.loads((directory / "audit_evidence_validation.json").read_text(encoding="utf-8"))
                if validation != saved_validation:
                    raise ResumeError("audit evidence validation changed")
                triage = json.loads((directory / "triage.json").read_text(encoding="utf-8"))
                if parsed_audit["findings"] and "decisions" in triage:
                    actionable = {x["finding_id"] for x in validation["findings"]
                                  if x["evidence_status"] == "VALID" and x["duplicate_of"] is None}
                    parsed_dispute = parse_disputes(json.dumps(triage), snapshot["snapshot_id"], actionable)
                    dispute_validation = validate_disputes(
                        snapshot, parsed_audit, validation, parsed_dispute, self.config.get("audit_scope_files"),
                        tests, directory, {item["id"] for item in self.config["protected_tests"]})
                    saved_dispute = json.loads((directory / "dispute_validation.json").read_text(encoding="utf-8"))
                    if dispute_validation != saved_dispute:
                        raise ResumeError("dispute validation changed")
                    if machine.state == State.SAFE:
                        again = json.loads((directory / "reassessment.json").read_text(encoding="utf-8"))
                        parsed_again = parse_reassessment(json.dumps(again), snapshot["snapshot_id"], dispute_validation)
                        if {x["outcome"] for x in parsed_again["outcomes"]} != {"AGREE_FALSE_POSITIVE"}:
                            raise ResumeError("SAFE reassessment has unresolved findings")
                elif machine.state == State.SAFE and parsed_audit["findings"]:
                    raise ResumeError("SAFE finding lacks triage")
        else:
            raise ResumeError("resume from active or partial state is unsafe")
        self.machine = machine
        self.iteration = 1
        self.reason = run.get("reason")
        self.created_utc = run["created_utc"]
        self.started = time.monotonic() - elapsed
