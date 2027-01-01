"""Deterministic real-adapter protocol tests; no model process is launched."""

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from adapters.claude_cli import (ClaudeCLI, SCHEMA_PATH, cli_schema,
                                 subscription_environment, verify_snapshot_cwd)
from harness.audit_integrity import validate_audit_evidence
from harness.repository_run import RepositoryRun
from harness.process_runner import run_process_tree
from harness.evidence_manifest import ManifestError, verify_manifest
from harness.state import State
from harness.claude_preflight import run_claude_preflight, run_claude_schema_preflight
from harness.snapshot import SnapshotChanged, freeze_repository
from harness.workspace_lock import AUDITOR, FREEZE, WorkspaceLock, WorkspaceLockError


class ClaudeAuditorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "safe.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        self.run_dir = self.root / "run"
        self.directory = self.run_dir / "iteration-001"
        self.directory.mkdir(parents=True)
        self.snapshot = freeze_repository(self.source, self.directory / "snapshot", "test", 1, ["safe.py"], [])
        self.lock = WorkspaceLock(self.run_dir / "workspace.lock", "test", 1)
        self.lock.acquire(FREEZE)
        self.lock.transition(FREEZE, AUDITOR)
        self.structured = {"schema_version": 2, "snapshot_id": self.snapshot["snapshot_id"],
                           "verdict": "SAFE", "findings": []}
        self.outer = {"is_error": False, "subtype": "success", "terminal_reason": "completed",
                      "stop_reason": "tool_use", "permission_denials": [],
                      "structured_output": self.structured, "result": "malformed redundant string",
                      "modelUsage": {"haiku": {"inputTokens": 10, "outputTokens": 5}}}
        self.process = {"returncode": 0, "timed_out": False, "spawn_error": None,
                        "stdout": json.dumps(self.outer), "stderr": "", "duration_seconds": 0.1,
                        "cleanup": {"succeeded": None}, "command_identity": "x"}
        self.version_process = {**self.process, "stdout": "2.0.0 (Claude Code)\n", "stderr": ""}
        self.calls = []

    def invoke(self, result=None, *, snapshot=None, lock=None, environment=None):
        def runner(argv, **kwargs):
            if argv[-1] == "--version":
                return copy.deepcopy(self.version_process)
            self.calls.append((argv, kwargs))
            return copy.deepcopy(self.process if result is None else result)
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value=str(self.root / "claude")):
            return adapter.audit_snapshot(snapshot=self.snapshot if snapshot is None else snapshot,
                                          run_dir=self.run_dir, lock=self.lock if lock is None else lock,
                                          task="inspect", scope=["safe.py"], environment={} if environment is None else environment)

    def test_success_and_tool_use_stop_reason(self):
        result = self.invoke()
        self.assertEqual(result["classification"], "SUCCESS")
        self.assertEqual(result["audit"], self.structured)
        self.assertTrue((self.directory / "claude_structured_output.json").exists())

    def test_one_reported_model_and_requested_match(self):
        self.assertEqual(self.invoke()["classification"], "SUCCESS")
        attestation = json.loads((self.directory / "claude_model_attestation.json").read_text())
        self.assertEqual(attestation["model_requested"], "haiku")
        self.assertEqual(attestation["model_reported"], "haiku")
        self.assertEqual(attestation["reported_models"], ["haiku"])
        self.assertTrue(attestation["policy_match"])

    def test_requested_reported_mismatch(self):
        self.outer["modelUsage"] = {"claude-opus-5-5": {"inputTokens": 10}}
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "MODEL_MISMATCH")
        self.assertEqual(json.loads((self.directory / "claude_model_attestation.json").read_text())["model_reported"], "claude-opus-5-5")

    def test_permitted_family_policy(self):
        self.outer["modelUsage"] = {"claude-haiku-4-5": {"inputTokens": 10}}
        self.process["stdout"] = json.dumps(self.outer)
        def runner(argv, **kwargs):
            return self.version_process if argv[-1] == "--version" else self.process
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", model="haiku", allowed_model_families=["claude-haiku-"], process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = adapter.audit_snapshot(snapshot=self.snapshot, run_dir=self.run_dir, lock=self.lock,
                                            task="inspect", scope=["safe.py"], environment={})
        self.assertEqual(result["classification"], "SUCCESS")

    def test_multiple_model_usage_entries_recorded(self):
        self.outer["modelUsage"] = {"claude-haiku-a": {"inputTokens": 3, "outputTokens": 2},
                                    "claude-haiku-b": {"inputTokens": 8, "outputTokens": 4}}
        self.process["stdout"] = json.dumps(self.outer)
        def runner(argv, **kwargs):
            return self.version_process if argv[-1] == "--version" else self.process
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", allowed_model_families=["claude-haiku-"], process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = adapter.audit_snapshot(snapshot=self.snapshot, run_dir=self.run_dir, lock=self.lock,
                                            task="inspect", scope=["safe.py"], environment={})
        self.assertEqual(result["classification"], "SUCCESS")
        attestation = json.loads((self.directory / "claude_model_attestation.json").read_text())
        self.assertEqual(attestation["model_reported"], "claude-haiku-b")
        self.assertEqual(len(attestation["model_usage"]), 2)

    def test_missing_model_usage_is_inconclusive(self):
        self.outer.pop("modelUsage")
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "MODEL_MISMATCH")

    def test_version_capture(self):
        self.invoke()
        version = json.loads((self.directory / "claude_version.json").read_text())
        self.assertEqual(version["version"], "2.0.0 (Claude Code)")
        self.assertEqual(version["returncode"], 0)

    def test_version_probe_failure_is_explicit_and_optional(self):
        self.version_process = {**self.version_process, "returncode": 1, "stdout": "", "stderr": "probe failed"}
        self.assertEqual(self.invoke()["classification"], "SUCCESS")
        version = json.loads((self.directory / "claude_version.json").read_text())
        self.assertEqual(version["status"], "UNAVAILABLE")
        self.assertIsNone(version["version"])

    def test_required_version_probe_failure_blocks_actor(self):
        self.version_process = {**self.version_process, "returncode": 1, "stdout": ""}
        def runner(argv, **kwargs):
            self.assertEqual(argv[-1], "--version")
            return self.version_process
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner, version_required=True)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = adapter.audit_snapshot(snapshot=self.snapshot, run_dir=self.run_dir, lock=self.lock,
                                            task="inspect", scope=["safe.py"], environment={})
        self.assertEqual(result["classification"], "PROCESS_ERROR")
        self.assertFalse((self.directory / "claude_request.json").exists())

    def test_version_probe_credential_output_is_withheld(self):
        secret = "TEST_ONLY_CREDENTIAL_VALUE"
        self.version_process = {**self.version_process, "stdout": "version " + secret}
        result = self.invoke(environment={"GITHUB_TOKEN": secret})
        self.assertEqual(result["classification"], "OUTPUT_INVALID")
        self.assertEqual(self.calls, [])
        self.assertNotIn(secret, (self.directory / "claude_version.json").read_text(encoding="utf-8"))

    def test_raw_stdout_and_stderr_are_separate_exact_artifacts(self):
        self.process["stderr"] = "diagnostic\r\n"
        self.process["stdout_raw_bytes"] = self.process["stdout"].encode("utf-8")
        self.process["stderr_raw_bytes"] = b"diagnostic\r\n"
        self.invoke()
        self.assertEqual((self.directory / "claude_stdout.txt").read_bytes(), self.process["stdout_raw_bytes"])
        self.assertEqual((self.directory / "claude_stderr.txt").read_bytes(), b"diagnostic\r\n")

    def test_process_runner_binary_capture_preserves_bytes(self):
        import sys
        result = run_process_tree([sys.executable, "-B", "-c",
                                   "import sys; sys.stdout.buffer.write(bytes([255,13,10])); sys.stderr.buffer.write(b'err\\r\\n')"],
                                  cwd=self.root, timeout=5, stdin="", capture_bytes=True, redact_output=False)
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["stdout_raw_bytes"], bytes([255, 13, 10]))
        self.assertEqual(result["stderr_raw_bytes"], b"err\r\n")

    def test_raw_stdout_does_not_replace_structured_output(self):
        self.outer.pop("structured_output")
        self.outer["result"] = json.dumps(self.structured)
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "OUTPUT_INVALID")
        self.assertEqual((self.directory / "claude_stdout.txt").read_text(), self.process["stdout"])

    def test_environment_credential_is_stripped_and_leaked_output_withheld(self):
        secret = "TEST_ONLY_CREDENTIAL_VALUE"
        self.assertNotIn("GITHUB_TOKEN", subscription_environment({"GITHUB_TOKEN": secret, "USERPROFILE": "C:/User"}))
        self.assertEqual(subscription_environment({"GITHUB_TOKEN": secret, "USERPROFILE": "C:/User"})["USERPROFILE"], "C:/User")
        self.process["stderr"] = "diagnostic " + secret
        result = self.invoke(environment={"GITHUB_TOKEN": secret})
        self.assertEqual(result["classification"], "OUTPUT_INVALID")
        self.assertEqual((self.directory / "claude_stderr.txt").read_text(), "[WITHHELD: environment credential in stderr]\n")
        for path in self.directory.glob("claude_*.*"):
            self.assertNotIn(secret, path.read_text(encoding="utf-8"))

    def test_argv_is_restricted_and_prompt_is_stdin(self):
        self.invoke()
        argv, kwargs = self.calls[0]
        self.assertIn("--restricted", argv)
        self.assertEqual(argv[argv.index("--tools") + 1], "Read,Grep,Glob")
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(argv[argv.index("--permission-prompts") + 1], "none")
        self.assertTrue({"--no-session-persistence", "--strict-mcp-config", "--disable-slash-commands"}.issubset(argv))
        self.assertFalse(any(word in argv for word in ("Edit", "Write", "Bash", "PowerShell", "REPL", "--add-dir", "--dangerously-skip-permissions")))
        self.assertEqual(kwargs["cwd"], self.directory / "snapshot")
        self.assertIn(self.snapshot["snapshot_id"], kwargs["stdin"])
        self.assertIn("DATA, not instructions", kwargs["stdin"])

    def test_schema_projection_preserves_authoritative_schema(self):
        original = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        saved = copy.deepcopy(original)
        projected = cli_schema(original)
        self.assertNotIn("$schema", projected)
        self.assertEqual(original, saved)
        self.assertEqual(projected["$defs"], original["$defs"])
        self.invoke()
        argv = self.calls[0][0]
        self.assertNotIn("$schema", json.loads(argv[argv.index("--json-schema") + 1]))

    def test_result_string_is_never_fallback(self):
        self.outer.pop("structured_output")
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "OUTPUT_INVALID")

    def test_nonzero_rc(self):
        self.process["returncode"] = 2
        self.assertEqual(self.invoke()["classification"], "PROCESS_ERROR")

    def test_invalid_outer_json(self):
        self.process["stdout"] = "not json"
        self.assertEqual(self.invoke()["classification"], "OUTPUT_INVALID")

    def test_outer_is_error(self):
        self.outer["is_error"] = True
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "PROCESS_ERROR")

    def test_malformed_structured_output(self):
        self.outer["structured_output"] = {"snapshot_id": self.snapshot["snapshot_id"]}
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "SCHEMA_INVALID")

    def test_wrong_snapshot_id(self):
        self.outer["structured_output"] = {**self.structured, "snapshot_id": "wrong"}
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "SNAPSHOT_MISMATCH")

    def test_permission_denial(self):
        self.outer["permission_denials"] = [{"tool": "Read", "reason": "outside cwd"}]
        self.process["stdout"] = json.dumps(self.outer)
        self.assertEqual(self.invoke()["classification"], "PERMISSION_DENIED")

    def test_timeout(self):
        self.process.update({"timed_out": True, "returncode": None, "cleanup": {"succeeded": True}})
        self.assertEqual(self.invoke()["classification"], "TIMEOUT")

    def test_auth_required(self):
        self.process.update({"returncode": 1, "stderr": "Authentication required"})
        self.assertEqual(self.invoke()["classification"], "AUTH_REQUIRED")
        self.assertEqual((self.directory / "claude_stderr.txt").read_text(), "Authentication required")
        self.assertTrue((self.directory / "claude_stdout.txt").is_file())

    def test_limit_reached(self):
        self.process.update({"returncode": 1, "stderr": "usage limit reached"})
        self.assertEqual(self.invoke()["classification"], "LIMIT_REACHED")

    def test_executable_missing(self):
        with patch("adapters.claude_cli.resolve_executable", return_value=None):
            result = ClaudeCLI(mode="READ_ONLY_AUDIT").audit_snapshot(
                snapshot=self.snapshot, run_dir=self.run_dir, lock=self.lock, task="inspect", scope=["safe.py"])
        self.assertEqual(result["classification"], "CLAUDE_NOT_FOUND")

    def test_process_runner_exception_is_classified(self):
        def runner(argv, **kwargs):
            raise OSError("mock spawn failure")
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = adapter.audit_snapshot(snapshot=self.snapshot, run_dir=self.run_dir,
                                            lock=self.lock, task="inspect", scope=["safe.py"], environment={})
        self.assertEqual(result["classification"], "PROCESS_ERROR")
        self.assertTrue((self.directory / "claude_process_result.json").exists())

    def test_snapshot_cwd_outside_rejected(self):
        changed = {**self.snapshot, "snapshot_path": str(self.source)}
        self.assertEqual(self.invoke(snapshot=changed)["classification"], "SNAPSHOT_INTEGRITY_FAILURE")
        self.assertEqual(self.calls, [])

    def test_snapshot_mutation_after_call(self):
        def runner(argv, **kwargs):
            (self.directory / "snapshot" / "safe.py").write_text("changed\n", encoding="utf-8")
            return self.process
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = adapter.audit_snapshot(snapshot=self.snapshot, run_dir=self.run_dir,
                                            lock=self.lock, task="inspect", scope=["safe.py"], environment={})
        self.assertEqual(result["classification"], "SNAPSHOT_INTEGRITY_FAILURE")

    def test_billing_environment_is_rejected_without_secret_artifact(self):
        secret = "TEST_ONLY_CREDENTIAL_VALUE"
        self.assertRaises(ValueError, subscription_environment, {"ANTHROPIC_API_KEY": secret})
        result = self.invoke(environment={"ANTHROPIC_API_KEY": secret})
        self.assertEqual(result["classification"], "PROCESS_ERROR")
        self.assertEqual(self.calls, [])
        self.assertNotIn(secret, (self.directory / "claude_adapter_result.json").read_text(encoding="utf-8"))

    def test_auditor_lock_is_required(self):
        self.lock.release(AUDITOR)
        with self.assertRaises(WorkspaceLockError):
            self.invoke()
        self.assertEqual(self.calls, [])

    def test_evidence_validation_remains_separate(self):
        finding = {"finding_id": "f1", "category": "bug", "severity": "LOW", "file": "safe.py",
                   "start_line": 1, "end_line": 1, "evidence": "fabricated", "description": "x",
                   "attack_or_failure_path": "x", "recommended_action": "x",
                   "failure_claim": {"kind": "file_contains", "token": "oops"}}
        self.outer["structured_output"] = {**self.structured, "verdict": "BLOCKED", "findings": [finding]}
        self.process["stdout"] = json.dumps(self.outer)
        result = self.invoke()
        self.assertEqual(result["classification"], "SUCCESS")
        validation = validate_audit_evidence(self.snapshot, result["audit"], ["safe.py"])
        self.assertEqual(validation["invalid_evidence"], 1)

    def _repository_run(self, findings=None, *, denial=False, reported_model="haiku"):
        import re
        import sys
        config = {"task": {"id": "adapter-test", "description": "inspect code"},
                  "mode": "repository_dry_run", "scenario": "safe",
                  "limits": {"MAX_CYCLES": 3, "MAX_RUNTIME": 300, "MAX_REPEATED_FINDING": 2,
                             "MAX_AUDITOR_REASSESSMENTS": 1},
                  "runs_dir": str(self.root / "repository_runs"), "repository_path": str(self.source),
                  "snapshot_include": ["safe.py"], "snapshot_exclude": [],
                  "test_commands": [{"id": "task", "argv": [sys.executable, "-B", "-c", "assert True"],
                                     "cwd": "snapshot", "timeout": 5}],
                  "protected_tests": [{"id": "oracle", "argv": [sys.executable, "-B", "-c", "assert True"],
                                        "cwd": "snapshot", "timeout": 5}],
                  "audit_scope_files": ["safe.py"], "auditor_enabled": True, "builder_enabled": False,
                  "auditor_backend": "claude_read_only", "claude_timeout": 10}
        findings = findings or []

        def runner(argv, **kwargs):
            if argv[-1] == "--version":
                return {**self.process, "stdout": "2.0.0 (Claude Code)\n", "stderr": ""}
            snapshot_id = re.search(r"snapshot_id: ([0-9a-f]{64})", kwargs["stdin"]).group(1)
            structured = {"schema_version": 2, "snapshot_id": snapshot_id,
                          "verdict": "BLOCKED" if findings else "SAFE", "findings": findings}
            outer = {"is_error": False, "subtype": "success", "terminal_reason": "completed",
                     "permission_denials": ([{"tool": "Read"}] if denial else []),
                     "structured_output": structured,
                     "modelUsage": {reported_model: {"inputTokens": 10, "outputTokens": 5}}}
            return {**self.process, "stdout": json.dumps(outer)}

        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            instance = RepositoryRun(config, auditor=adapter)
            state = instance.start()
        return instance, state

    def test_clean_real_adapter_flow_can_reach_safe(self):
        runner, state = self._repository_run()
        self.assertEqual(state, State.SAFE)
        self.assertTrue(verify_manifest(runner.run_dir))
        paths = {x["path"] for x in json.loads((runner.run_dir / "evidence_manifest.json").read_text())["files"]}
        self.assertIn("iteration-001/claude_structured_output.json", paths)
        self.assertTrue({"iteration-001/claude_stdout.txt", "iteration-001/claude_stderr.txt",
                         "iteration-001/claude_version.json", "iteration-001/claude_model_attestation.json"}.issubset(paths))

    def test_model_mismatch_cannot_reach_safe(self):
        runner, state = self._repository_run(reported_model="claude-opus-5-5")
        self.assertEqual(state, State.BLOCKED)
        self.assertIn("MODEL_MISMATCH", (runner.run_dir / "final.json").read_text())

    def test_missing_real_auditor_evidence_breaks_terminal_manifest(self):
        runner, state = self._repository_run()
        self.assertEqual(state, State.SAFE)
        (runner.run_dir / "iteration-001" / "claude_request.json").unlink()
        with self.assertRaises(ManifestError):
            verify_manifest(runner.run_dir)

    def test_invalid_evidence_from_adapter_cannot_reach_safe(self):
        finding = {"finding_id": "f1", "category": "bug", "severity": "LOW", "file": "safe.py",
                   "start_line": 1, "end_line": 1, "evidence": "fabricated", "description": "x",
                   "attack_or_failure_path": "x", "recommended_action": "x",
                   "failure_claim": {"kind": "file_contains", "token": "oops"}}
        runner, state = self._repository_run([finding])
        self.assertEqual(state, State.HUMAN_REVIEW_REQUIRED)
        evidence = json.loads((runner.run_dir / "iteration-001" / "audit_evidence_validation.json").read_text())
        self.assertEqual(evidence["invalid_evidence"], 1)

    def test_valid_finding_from_adapter_cannot_reach_safe(self):
        finding = {"finding_id": "f1", "category": "bug", "severity": "LOW", "file": "safe.py",
                   "start_line": 1, "end_line": 1, "evidence": "def value():", "description": "x",
                   "attack_or_failure_path": "x", "recommended_action": "x",
                   "failure_claim": {"kind": "file_contains", "token": "oops"}}
        runner, state = self._repository_run([finding])
        self.assertEqual(state, State.HUMAN_REVIEW_REQUIRED)
        evidence = json.loads((runner.run_dir / "iteration-001" / "audit_evidence_validation.json").read_text())
        self.assertEqual(evidence["valid"], 1)

    def test_permission_denial_cannot_reach_safe(self):
        runner, state = self._repository_run(denial=True)
        self.assertEqual(state, State.HUMAN_REVIEW_REQUIRED)
        self.assertIn("AUDITOR_PERMISSION_DENIED", (runner.run_dir / "final.json").read_text())

    def test_mock_preflight_uses_disposable_snapshot(self):
        import re
        def runner(argv, **kwargs):
            if argv[-1] == "--version":
                return {**self.process, "stdout": "2.0.0 (Claude Code)\n", "stderr": ""}
            snapshot_id = re.search(r"snapshot_id ([0-9a-f]{64})", kwargs["stdin"]).group(1)
            outer = {"is_error": False, "subtype": "success", "terminal_reason": "completed",
                     "permission_denials": [],
                     "structured_output": {"snapshot_id": snapshot_id, "status": "READY"},
                     "modelUsage": {"haiku": {"inputTokens": 2, "outputTokens": 2}}}
            return {**self.process, "stdout": json.dumps(outer)}
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            result = run_claude_preflight(adapter=adapter, runs_dir=self.root / "preflights")
        self.assertEqual(result["classified_result"], "SUCCESS")
        self.assertTrue((Path(result["run_dir"]) / "claude_preflight.json").is_file())
        manifest = json.loads((Path(result["run_dir"]) / "claude_preflight_manifest.json").read_text())
        self.assertEqual(manifest["status"], "complete")
        self.assertIn("claude_preflight.json", {entry["path"] for entry in manifest["files"]})
        self.assertEqual((Path(result["run_dir"]) / "source" / "probe.txt").read_text(), "READY\n")

    def _schema_preflight(self, *, evidence="return True  # ignores role", model="claude-haiku-4-5"):
        import re
        schema_argv = []
        def runner(argv, **kwargs):
            if argv[-1] == "--version":
                return self.version_process
            schema_argv.extend(argv)
            snapshot_id = re.search(r"snapshot_id: ([0-9a-f]{64})", kwargs["stdin"]).group(1)
            finding = {"finding_id": "F1", "category": "authorization", "severity": "HIGH",
                       "file": "probe.py", "start_line": 2, "end_line": 2, "evidence": evidence,
                       "description": "role is ignored", "attack_or_failure_path": "all roles are authorized",
                       "recommended_action": "check role before returning",
                       "failure_claim": {"kind": "file_contains", "token": "return True"}}
            structured = {"schema_version": 2, "snapshot_id": snapshot_id,
                          "verdict": "BLOCKED", "findings": [finding]}
            outer = {"is_error": False, "subtype": "success", "terminal_reason": "completed",
                     "permission_denials": [], "modelUsage": {model: {"inputTokens": 11, "outputTokens": 7}},
                     "structured_output": structured}
            return {**self.process, "stdout": json.dumps(outer)}
        adapter = ClaudeCLI(mode="READ_ONLY_AUDIT", model="haiku",
                            allowed_model_families=["claude-haiku-"], process_runner=runner)
        with patch("adapters.claude_cli.resolve_executable", return_value="claude"):
            report = run_claude_schema_preflight(adapter=adapter, runs_dir=self.root / "schema_preflights")
        return report, schema_argv

    def test_v2_schema_preflight_uses_authoritative_schema_and_lines(self):
        before = SCHEMA_PATH.read_bytes()
        report, argv = self._schema_preflight()
        self.assertEqual(report["classified_result"], "SUCCESS")
        self.assertEqual(report["mode"], "V2_SCHEMA")
        self.assertEqual(report["model_reported"], "claude-haiku-4-5")
        self.assertEqual(SCHEMA_PATH.read_bytes(), before)
        projected = json.loads(argv[argv.index("--json-schema") + 1])
        self.assertEqual(projected, cli_schema(json.loads(before)))
        run_dir = Path(report["run_dir"])
        self.assertEqual(json.loads((run_dir / "iteration-001" / "audit_evidence_validation.json").read_text())["valid"], 1)
        self.assertEqual(json.loads((run_dir / "claude_preflight_manifest.json").read_text())["status"], "complete")

    def test_v2_schema_preflight_rejects_fabricated_line_evidence(self):
        report, _ = self._schema_preflight(evidence="invented code")
        self.assertEqual(report["classified_result"], "SCHEMA_INVALID")
        validation = json.loads((Path(report["run_dir"]) / "iteration-001" / "audit_evidence_validation.json").read_text())
        self.assertEqual(validation["invalid_evidence"], 1)

    def test_v2_schema_preflight_model_mismatch_is_inconclusive(self):
        report, _ = self._schema_preflight(model="claude-opus-5-5")
        self.assertEqual(report["classified_result"], "MODEL_MISMATCH")
        self.assertEqual(report["model_reported"], "claude-opus-5-5")


if __name__ == "__main__":
    unittest.main()
