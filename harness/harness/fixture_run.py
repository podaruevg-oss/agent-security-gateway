"""Single controlled Codex builder iteration on a disposable Harness fixture."""

from datetime import datetime
import json
from pathlib import Path

from adapters.codex_cli import CodexCLI
from adapters.claude_cli import ClaudeCLI
from .attestation import AttestationError, attest, diff, inventory
from .builder_contract import acceptance_evidence, make_task, parse_model_result, render_prompt
from .config import FIXTURE_AREA, PROTECTED
from .contracts import ContractError
from .orchestrator import write_json
from .process_runner import run_test_groups
from .repository_run import RepositoryRun
from .snapshot import freeze_repository, verify_repository
from .source_context import SourceContextError, create_source_context, verify_source_context
from .state import State
from .trusted_apply import ProposalError, apply_proposals, validate_proposals
from .workspace_lock import BUILDER, FREEZE


class FixtureRun(RepositoryRun):
    def __init__(self, config, builder_adapter=None, auditor=None, triager=None, run_id=None):
        if config.get("mode") != "fixture_execution" or config.get("execution_mode") != "FIXTURE_EXECUTION" or config.get("builder_enabled") is not True:
            raise ValueError("controlled fixture execution policy required")
        workspace = Path(config["repository_path"]).resolve(strict=True)
        fixture_root = Path(config["fixture_root"]).resolve(strict=True)
        write_roots = {Path(p).resolve() for p in config["allowed_write_roots"]}
        if not fixture_root.is_relative_to(FIXTURE_AREA) or workspace == fixture_root or not workspace.is_relative_to(fixture_root) or workspace not in write_roots or any(workspace == p or workspace.is_relative_to(p) or p.is_relative_to(workspace) for p in PROTECTED):
            raise ValueError("fixture workspace policy mismatch")
        try:
            marker = json.loads((workspace / ".harness-disposable.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("disposable fixture marker missing") from exc
        if marker != {"owner": "Harness", "disposable": True} or config.get("disposable") is not True:
            raise ValueError("fixture not marked disposable")
        if auditor is None and config.get("auditor_backend") == "claude_read_only":
            auditor = ClaudeCLI(mode="READ_ONLY_AUDIT", model=config.get("claude_model", "haiku"),
                                expected_model=config.get("claude_expected_model"),
                                allowed_reported_models=config.get("claude_allowed_reported_models", []),
                                allowed_model_families=config.get("claude_allowed_model_families", []),
                                version_required=config.get("claude_version_required", False))
        super().__init__(config, auditor=auditor, triager=triager, run_id=run_id)
        self.builder_adapter = builder_adapter or CodexCLI(mode="FIXTURE_EXECUTION", model=config["codex_model"])

    def resume(self):
        raise ValueError("fixture builder runs cannot be resumed in this pass")

    def _skip(self, directory, reason):
        for name in ("tests_result.json", "snapshot.json", "audit.json", "triage.json"):
            path = directory / name
            if not path.exists():
                write_json(path, {"status": "skipped", "reason": reason})

    @staticmethod
    def _valid_execution(execution, workspace):
        required = {"returncode", "timed_out", "spawn_error", "cleanup", "started_utc",
                    "ended_utc", "duration_seconds", "command_identity", "argv", "cwd", "stdout", "stderr"}
        if not isinstance(execution, dict) or not required <= set(execution):
            return False
        if type(execution["timed_out"]) is not bool or (execution["returncode"] is not None and type(execution["returncode"]) is not int):
            return False
        if execution["cwd"] != str(workspace) or not isinstance(execution["argv"], list) or not execution["argv"] or any(not isinstance(x, str) for x in execution["argv"]):
            return False
        if not isinstance(execution["command_identity"], str) or not execution["command_identity"] or not isinstance(execution["stdout"], str) or not isinstance(execution["stderr"], str):
            return False
        if not isinstance(execution["cleanup"], dict) or type(execution["cleanup"].get("attempted")) is not bool or not (execution["cleanup"].get("succeeded") is None or type(execution["cleanup"].get("succeeded")) is bool):
            return False
        if execution["spawn_error"] is not None and not isinstance(execution["spawn_error"], str):
            return False
        if not isinstance(execution["duration_seconds"], (int, float)) or execution["duration_seconds"] < 0:
            return False
        try:
            start = datetime.fromisoformat(execution["started_utc"])
            end = datetime.fromisoformat(execution["ended_utc"])
            return start.tzinfo is not None and end.tzinfo is not None and end >= start
        except (TypeError, ValueError):
            return False

    def _prepare(self):
        self.iteration = 1
        directory = self.run_dir / "iteration-001"
        directory.mkdir()
        self._move(State.BUILDER_RUNNING)
        workspace = Path(self.config["repository_path"]).resolve(strict=True)
        lock = self._lock()
        lock.acquire(BUILDER)
        lock.require(BUILDER)
        before = inventory(workspace)
        observed_before = {str(Path(root).resolve(strict=True)): inventory(root, exclude_roots=(workspace,))
                           for root in self.config["attestation_observe_roots"]}
        task = make_task(self.config, self.run_id, self.iteration)
        try:
            source_context = create_source_context(
                task, task["readable_context_files"],
                max_file_bytes=self.config["builder_source_max_file_bytes"],
                max_total_bytes=self.config["builder_source_max_total_bytes"])
            verify_source_context(source_context, before)
            write_json(directory / "builder_source_context.json", source_context)
            task["source_context_id"] = source_context["source_context_id"]
            task["source_hashes"] = {item["relative_path"]: item["sha256"] for item in source_context["files"]}
            write_json(directory / "builder_task.json", task)
            prompt_path = directory / "builder_prompt.md"
            prompt_path.write_text(render_prompt(task, source_context), encoding="utf-8")
            verify_source_context(source_context, before, inventory(workspace))
        except (SourceContextError, AttestationError, OSError, ValueError) as exc:
            write_json(directory / "builder_result.json", {
                "schema_version": 1, "task_id": task["task_id"], "run_id": self.run_id,
                "iteration": self.iteration, "process_success": False, "task_success": False,
                "execution": {"not_started": True}, "model_error": f"source context rejected: {type(exc).__name__}: {exc}",
                "attestation": {"valid": False, "before": before, "after": None, "changes": [],
                                "observe_before": observed_before, "observe_after": None,
                                "violations": ["source context invalid or workspace changed before builder"]},
                "acceptance_evidence": []})
            lock.release(BUILDER)
            self._skip(directory, "source context invalid")
            self._move(State.BLOCKED, "BUILDER_SOURCE_CONTEXT_INVALID")
            return
        model_path = directory / "builder_model_result.json"
        execution = self.builder_adapter.execute_fixture(config=self.config, lock=lock,
                                                         prompt_path=prompt_path, output_path=model_path)
        lock.require(BUILDER)
        try:
            file_report = attest(workspace, before, observed_before, self.config["attestation_observe_roots"])
        except (AttestationError, OSError, ValueError) as exc:
            file_report = {"valid": False, "before": before, "after": None, "changes": [],
                           "observe_before": observed_before, "observe_after": None,
                           "violations": [f"{type(exc).__name__}: {exc}"]}
        if any(change["path"] == ".harness-disposable.json" for change in file_report["changes"]):
            file_report["valid"] = False
            file_report["violations"].append("disposable fixture marker changed")
        allowed_task_files = set(task["allowed_task_files"])
        for change in file_report["changes"]:
            if change["path"] not in allowed_task_files:
                file_report["valid"] = False
                file_report["violations"].append(f"unlisted task file changed: {change['path']}")
            if change["kind"] in {"CREATED", "DELETED"}:
                file_report["valid"] = False
                file_report["violations"].append(f"unexpected file {change['kind'].lower()}: {change['path']}")
        if file_report["changes"]:
            file_report["valid"] = False
            file_report["violations"].append("read-only builder changed fixture before trusted apply")
        try:
            verify_source_context(source_context, before)
        except SourceContextError as exc:
            file_report["valid"] = False
            file_report["violations"].append(str(exc))
        write_json(directory / "builder_pre_apply_attestation.json", file_report)
        well_formed = self._valid_execution(execution, workspace)
        process_success = bool(well_formed and execution["returncode"] == 0 and not execution["timed_out"] and execution["spawn_error"] is None)
        model_result = None
        model_error = None
        if process_success:
            try:
                model_result = parse_model_result(model_path, self.config["task"]["id"],
                                                  max_bytes=min(8388608, self.config["builder_proposal_max_total_bytes"] * 6 + 65536))
            except ContractError as exc:
                model_error = str(exc)
        else:
            model_error = "process failed or builder execution result malformed"
        public_model_result = None if model_result is None else {**model_result, "proposed_changes": [
            {"path": p.get("path"), "expected_before_sha256": p.get("expected_before_sha256"),
             "content": "<redacted; see bounded builder_model_result.json>"} if isinstance(p, dict) else {"invalid_element": True}
            for p in model_result["proposed_changes"]]}
        builder_result = {"schema_version": 1, "task_id": self.config["task"]["id"],
                          "run_id": self.run_id, "iteration": self.iteration,
                          "prompt_path": str(prompt_path), "expected_output_path": str(model_path),
                          "source_context_id": source_context["source_context_id"],
                          "process_success": process_success, "task_success": False,
                          "execution": execution if well_formed else {"invalid_result": repr(execution)},
                          "model_result": public_model_result, "model_error": model_error,
                          "attestation": file_report, "acceptance_evidence": []}
        write_json(directory / "builder_result.json", builder_result)
        if not process_success or not file_report["valid"] or model_error:
            write_json(directory / "proposal_validation.json", {"valid": False, "reason": "builder process, contract, or pre-apply attestation failed", "proposals": []})
            write_json(directory / "trusted_apply.json", {"status": "not_started", "rollback": {"status": "not_needed"}})
            if well_formed and execution["timed_out"] and execution["cleanup"].get("succeeded") is False:
                # A possibly live child makes this lock intentionally non-recoverable.
                pass
            else:
                lock.release(BUILDER)
            self._skip(directory, "builder validation failed")
            self._move(State.BLOCKED, "BUILDER_VALIDATION_FAILED")
            return
        try:
            validated, proposal_evidence = validate_proposals(
                model_result["proposed_changes"], task["allowed_task_files"], workspace, before,
                max_file_bytes=self.config["builder_proposal_max_file_bytes"],
                max_total_bytes=self.config["builder_proposal_max_total_bytes"])
            validation = {"valid": True, "reason": None, "proposals": proposal_evidence,
                          "total_bytes": sum(item["size"] for item in proposal_evidence)}
        except (ProposalError, OSError, ValueError) as exc:
            validation = {"valid": False, "reason": f"{type(exc).__name__}: {exc}",
                          "proposals": [{"index": index, "path": item.get("path") if isinstance(item, dict) else None,
                                         "decision": "rejected"} for index, item in enumerate(model_result["proposed_changes"])]}
        write_json(directory / "proposal_validation.json", validation)
        builder_result["proposal_validation"] = validation
        if not validation["valid"]:
            write_json(directory / "trusted_apply.json", {"status": "not_started", "rollback": {"status": "not_needed"}})
            write_json(directory / "builder_result.json", builder_result)
            lock.release(BUILDER)
            self._skip(directory, "proposal validation failed")
            self._move(State.BLOCKED, "PROPOSAL_VALIDATION_FAILED")
            return
        apply_result = apply_proposals(validated, workspace, before)
        write_json(directory / "trusted_apply.json", apply_result)
        builder_result["trusted_apply"] = apply_result
        if apply_result["status"] != "applied":
            try:
                rollback_attestation = attest(workspace, before, observed_before, self.config["attestation_observe_roots"])
                if rollback_attestation["changes"]:
                    rollback_attestation["valid"] = False
                    rollback_attestation["violations"].append("fixture differs from pre-execution state after failed apply")
            except (AttestationError, OSError, ValueError) as exc:
                rollback_attestation = {"valid": False, "after": None, "changes": [],
                                        "violations": [f"rollback attestation failed: {type(exc).__name__}: {exc}"]}
            write_json(directory / "post_edit_attestation.json", rollback_attestation)
            builder_result["attestation"] = rollback_attestation
            write_json(directory / "builder_result.json", builder_result)
            lock.release(BUILDER)
            self._skip(directory, "trusted apply failed")
            reason = "ROLLBACK_INTEGRITY_FAILURE" if apply_result["rollback"]["status"] == "incomplete" else "TRUSTED_APPLY_FAILED"
            self._move(State.BLOCKED, reason)
            return
        try:
            post = attest(workspace, before, observed_before, self.config["attestation_observe_roots"])
            proposed = {item["path"]: item for item in proposal_evidence}
            after_files = {item["path"]: item for item in post["after"]["files"]}
            for change in post["changes"]:
                if change["kind"] != "MODIFIED" or change["path"] not in proposed:
                    post["violations"].append(f"unexpected post-edit change: {change['kind']} {change['path']}")
            for relative, item in proposed.items():
                actual = after_files.get(relative)
                prior = next(entry for entry in before["files"] if entry["path"] == relative)
                if actual is None or actual["sha256"] != item["proposed_sha256"] or actual["canonical_path"] != prior["canonical_path"] or actual["mode"] != prior["mode"]:
                    post["violations"].append(f"post-edit content or metadata mismatch: {relative}")
            post["valid"] = not post["violations"]
        except (AttestationError, OSError, ValueError) as exc:
            post = {"valid": False, "after": None, "changes": [], "violations": [f"{type(exc).__name__}: {exc}"]}
        write_json(directory / "post_edit_attestation.json", post)
        builder_result["attestation"] = post
        write_json(directory / "builder_result.json", builder_result)
        if not post["valid"]:
            lock.release(BUILDER)
            self._skip(directory, "post-edit attestation failed")
            self._move(State.BLOCKED, "POST_EDIT_ATTESTATION_FAILED")
            return
        file_report = post
        self._move(State.BUILDER_DONE)
        lock.transition(BUILDER, FREEZE)
        self._move(State.TESTS_RUNNING)
        tests = run_test_groups(self.config["test_commands"], self.config["protected_tests"], workspace, workspace)
        write_json(directory / "tests_result.json", tests)
        try:
            after_tests = inventory(workspace)
            test_changes = diff(file_report["after"], after_tests)
        except (AttestationError, OSError, ValueError) as exc:
            test_changes = [{"error": str(exc)}]
        if not tests["passed"] or test_changes:
            builder_result["test_side_effects"] = test_changes
            write_json(directory / "builder_result.json", builder_result)
            lock.release(FREEZE)
            self._move(State.TESTS_FAILED, "configured tests failed or changed fixture")
            self._skip(directory, "tests failed")
            self._move(State.BLOCKED)
            return
        evidence = acceptance_evidence(self.config["acceptance_criteria"], workspace, tests)
        builder_result["acceptance_evidence"] = evidence
        builder_result["task_success"] = process_success and file_report["valid"] and tests["passed"] and all(item["passed"] for item in evidence)
        write_json(directory / "builder_result.json", builder_result)
        if not builder_result["task_success"]:
            lock.release(FREEZE)
            self._skip(directory, "acceptance criteria failed")
            self._move(State.BLOCKED, "TASK_VALIDATION_FAILED")
            return
        snapshot = freeze_repository(workspace, directory / "snapshot", self.config["task"]["id"],
                                     self.iteration, self.config["snapshot_include"],
                                     self.config["snapshot_exclude"])
        write_json(directory / "snapshot.json", snapshot)
        verify_repository(snapshot)
        lock.release(FREEZE)
        self._move(State.SNAPSHOT_READY)
