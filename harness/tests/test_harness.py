import json
from pathlib import Path
import tempfile
import unittest

from adapters.claude_cli import ClaudeCLI
from adapters.codex_cli import CodexCLI
from harness.contracts import ContractError, parse_audit, parse_triage
from harness.orchestrator import Orchestrator
from harness.snapshot import freeze, verify, SnapshotChanged
from harness.state import InvalidTransition, State, StateMachine


ROOT = Path(__file__).resolve().parents[1]
TEMP = ROOT / "_temp"
TEMP.mkdir(exist_ok=True)


def finding():
    return {"id": "F-1", "severity": "HIGH", "category": "correctness", "file": "a.txt",
            "location": "line 1", "description": "bad", "attack_or_failure_path": "fails",
            "evidence": "observed", "verification_method": "read file",
            "blocks_current_task": True, "remediation_direction": "fix"}


def audit(findings=None, snapshot="snapshot", verdict="BLOCKED"):
    return json.dumps({"schema_version": 1, "snapshot_id": snapshot, "verdict": verdict,
                       "findings": [finding()] if findings is None else findings})


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=TEMP)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.config = {"task": {"id": "task-1", "description": "mock test"},
                       "mode": "mock", "scenario": "safe", "workspace": str(self.workspace),
                       "runs_dir": str(self.root / "runs"),
                       "limits": {"MAX_CYCLES": 3, "MAX_RUNTIME": 300,
                                  "MAX_REPEATED_FINDING": 2,
                                  "MAX_AUDITOR_REASSESSMENTS": 1}}

    def run_scenario(self, scenario):
        self.config["scenario"] = scenario
        runner = Orchestrator(self.config)
        state = runner.execute()
        return runner, state

    def test_valid_state_transitions(self):
        machine = StateMachine()
        for state in (State.BUILDER_RUNNING, State.BUILDER_DONE, State.TESTS_RUNNING,
                      State.SNAPSHOT_READY, State.AUDITOR_RUNNING, State.AUDIT_DONE, State.SAFE):
            machine.move(state)
        self.assertEqual(machine.state, State.SAFE)

    def test_invalid_transition_rejected(self):
        machine = StateMachine()
        with self.assertRaises(InvalidTransition):
            machine.move(State.AUDITOR_RUNNING)

    def test_stable_snapshot_identity(self):
        (self.workspace / "a.txt").write_text("a", encoding="utf-8")
        one = freeze(self.workspace, self.root / "snapshot1", "task-1", 1, {})
        two = freeze(self.workspace, self.root / "snapshot2", "task-1", 2, {})
        self.assertEqual(one["snapshot_id"], two["snapshot_id"])
        self.assertTrue(verify(one))

    def test_modified_file_changes_snapshot_identity(self):
        path = self.workspace / "a.txt"
        path.write_text("a", encoding="utf-8")
        one = freeze(self.workspace, self.root / "snapshot1", "task-1", 1, {})
        path.write_text("b", encoding="utf-8")
        two = freeze(self.workspace, self.root / "snapshot2", "task-1", 2, {})
        self.assertNotEqual(one["snapshot_id"], two["snapshot_id"])

    def test_malformed_auditor_json_rejected(self):
        with self.assertRaises(ContractError):
            parse_audit("{", "snapshot")

    def test_unknown_schema_version_rejected(self):
        value = json.loads(audit())
        value["schema_version"] = 2
        with self.assertRaises(ContractError):
            parse_audit(json.dumps(value), "snapshot")

    def test_duplicate_json_keys_rejected(self):
        raw = '{"schema_version":1,"schema_version":1,"snapshot_id":"snapshot","verdict":"SAFE","findings":[]}'
        with self.assertRaises(ContractError):
            parse_audit(raw, "snapshot")

    def test_duplicate_finding_ids_rejected(self):
        with self.assertRaises(ContractError):
            parse_audit(audit([finding(), finding()]), "snapshot")

    def test_wrong_snapshot_rejected(self):
        with self.assertRaises(ContractError):
            parse_audit(audit(snapshot="other"), "snapshot")

    def test_false_positive_without_evidence_rejected(self):
        raw = json.dumps({"schema_version": 1, "snapshot_id": "snapshot",
                          "decisions": [{"finding_id": "F-1", "classification": "FALSE_POSITIVE", "evidence": {}}]})
        with self.assertRaises(ContractError):
            parse_triage(raw, "snapshot", [finding()])

    def test_unresolved_disagreement_requires_human_review(self):
        runner, state = self.run_scenario("disagree")
        self.assertEqual(state, State.HUMAN_REVIEW_REQUIRED)
        self.assertEqual(runner.reason, "UNRESOLVED_MODEL_DISAGREEMENT")

    def test_repeated_same_finding_stops(self):
        runner, state = self.run_scenario("blocked")
        self.assertEqual(state, State.LIMIT_REACHED)
        self.assertIn("MAX_REPEATED_FINDING", runner.reason)

    def test_max_cycles_stops(self):
        self.config["limits"]["MAX_CYCLES"] = 1
        runner, state = self.run_scenario("remediate")
        self.assertEqual(state, State.LIMIT_REACHED)
        self.assertEqual(runner.reason, "MAX_CYCLES")

    def test_mutation_or_elevation_request_stops(self):
        class StopBuilder:
            def __init__(self, request):
                self.request = request

            def build(self, workspace, iteration, context):
                return {"status": "stopped", "changed_files": [], "stop_request": self.request}
        for request in ("ADMIN_ACTION_REQUIRED", "ELEVATION_REQUIRED", "SERVICE_MUTATION_REQUIRED",
                        "ACL_MUTATION_REQUIRED", "PHYSICAL_INPUT_REQUIRED", "ARCHITECTURE_DECISION_REQUIRED",
                        "UNRESOLVED_MODEL_DISAGREEMENT", "LIMIT_REACHED"):
            with self.subTest(request=request):
                runner = Orchestrator(self.config, builder=StopBuilder(request))
                self.assertEqual(runner.execute(), State.LIMIT_REACHED if request == "LIMIT_REACHED" else State.BLOCKED)
                self.assertEqual(runner.reason, request)

    def test_auditor_cannot_start_before_snapshot(self):
        machine = StateMachine()
        machine.move(State.BUILDER_RUNNING)
        with self.assertRaises(InvalidTransition):
            machine.move(State.AUDITOR_RUNNING)

    def test_builder_cannot_mutate_while_auditor_running(self):
        runner = Orchestrator(self.config)
        for state in (State.BUILDER_RUNNING, State.BUILDER_DONE, State.TESTS_RUNNING,
                      State.SNAPSHOT_READY, State.AUDITOR_RUNNING):
            runner.machine.move(state)
        with self.assertRaises(InvalidTransition):
            runner._build(self.workspace, {})
        self.assertFalse((self.workspace / "artifact.txt").exists())

    def test_claude_disabled_by_default(self):
        adapter = ClaudeCLI()
        self.assertIn("claude", adapter.command())
        with self.assertRaises(RuntimeError):
            adapter.invoke("test", cwd=self.root, timeout=1)

    def test_mock_safe_end_to_end(self):
        runner, state = self.run_scenario("safe")
        self.assertEqual(state, State.SAFE)
        directory = runner.run_dir / "iteration-001"
        for name in ("builder_result.json", "tests_result.json", "snapshot.json", "audit.json", "triage.json"):
            self.assertTrue((directory / name).is_file(), name)
        self.assertEqual(json.loads((runner.run_dir / "final.json").read_text())["state"], "SAFE")

    def test_mock_blocked_remediation_safe(self):
        runner, state = self.run_scenario("remediate")
        self.assertEqual(state, State.SAFE)
        self.assertEqual(runner.iteration, 2)
        self.assertIn("REMEDIATION_REQUIRED", runner.machine.history)

    def test_frozen_copy_detects_tampering(self):
        (self.workspace / "a.txt").write_text("a")
        frozen = freeze(self.workspace, self.root / "snapshot", "task-1", 1, {})
        (Path(frozen["snapshot_path"]) / "a.txt").write_text("b")
        with self.assertRaises(SnapshotChanged):
            verify(frozen)

    def test_codex_adapter_command_is_separate(self):
        adapter = CodexCLI(model="configured-model")
        self.assertIn("configured-model", adapter.command())
        with self.assertRaises(RuntimeError):
            adapter.invoke("test", cwd=self.root, timeout=1)


if __name__ == "__main__":
    unittest.main()
