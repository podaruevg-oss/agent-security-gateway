"""Owns the workflow, persistence, limits, and all state transitions."""

import json
import hashlib
from pathlib import Path
import uuid

from adapters.mock_auditor import MockAuditor
from adapters.mock_builder import MockBuilder
from .contracts import parse_audit, parse_triage
from .evidence_manifest import MANIFEST_NAME, create_manifest
from .snapshot import freeze, verify
from .state import State, StateMachine
from .stop_conditions import Limits, stop_request


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def invocation(task_id, snapshot_id, role, contract):
    template = (Path(__file__).resolve().parents[1] / "prompts" / f"{role}.md").read_text(encoding="utf-8")
    allowed = (["edit supplied workspace", "return required JSON contract"] if role == "builder"
               else ["read supplied frozen snapshot", "return required JSON contract"])
    context = {"task_id": task_id, "snapshot_id": snapshot_id, "role": role,
            "allowed_operations": allowed,
            "forbidden_operations": ["change workflow state", "elevate", "mutate services or ACLs"],
            "required_json_contract": contract}
    context["prompt"] = template + "\n\nInvocation context:\n" + json.dumps(context, sort_keys=True)
    return context


class Orchestrator:
    def __init__(self, config, builder=None, auditor=None, run_id=None):
        self.config = config
        self.builder = builder or MockBuilder(config["scenario"])
        self.auditor = auditor or MockAuditor(config["scenario"])
        self.machine = StateMachine()
        self.limits = Limits(config["limits"])
        self.run_id = run_id or uuid.uuid4().hex
        if not self.run_id.isalnum():
            raise ValueError("invalid run ID")
        self.run_dir = Path(config["runs_dir"]) / self.run_id
        self.iteration = 0
        self.reason = None

    def _record(self):
        write_json(self.run_dir / "run.json", {"schema_version": 1, "run_id": self.run_id,
                   "task_id": self.config["task"]["id"], "mode": "mock", "state": self.machine.state.value,
                   "history": self.machine.history, "iteration": self.iteration,
                   "reason": self.reason})

    def _move(self, state, reason=None):
        self.machine.move(state)
        if reason:
            self.reason = reason
        self._record()

    def _limit(self):
        if self.limits.runtime_exceeded():
            self._move(State.LIMIT_REACHED, "MAX_RUNTIME")
            return True
        return False

    def _build(self, workspace, context):
        self.machine.require(State.BUILDER_RUNNING)
        return self.builder.build(workspace, self.iteration, context)

    def execute(self):
        if self.config["mode"] != "mock":
            raise ValueError("only mock mode can execute")
        self.run_dir.mkdir(parents=True, exist_ok=False)
        write_json(self.run_dir / "config.json", self.config)
        write_json(self.run_dir / "task.json", self.config["task"])
        self._record()
        try:
            self._loop()
        except Exception as exc:
            if self.machine.can_move(State.ERROR):
                self._move(State.ERROR, f"{type(exc).__name__}: {exc}")
            else:
                self.reason = f"{type(exc).__name__}: {exc}"
                self._record()
        finally:
            write_json(self.run_dir / "final.json", {"run_id": self.run_id,
                       "state": self.machine.state.value, "reason": self.reason,
                       "iterations": self.iteration})
            files = {p.relative_to(self.run_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in sorted(self.run_dir.rglob("*.json")) if p.name not in {"checkpoint.json", MANIFEST_NAME}}
            write_json(self.run_dir / "checkpoint.json", {"schema_version": 1, "files": files})
            write_json(self.run_dir / MANIFEST_NAME, create_manifest(self.run_dir))
        return self.machine.state

    def _loop(self):
        workspace = Path(self.config["workspace"])
        workspace.mkdir(parents=True, exist_ok=True)
        while True:
            if self._limit():
                return
            if self.iteration >= self.limits.max_cycles:
                self._move(State.LIMIT_REACHED, "MAX_CYCLES")
                return
            self.iteration += 1
            directory = self.run_dir / f"iteration-{self.iteration:03d}"
            directory.mkdir()
            self._move(State.BUILDER_RUNNING)
            prior_id = "NONE"
            if self.iteration > 1:
                prior = json.loads((self.run_dir / f"iteration-{self.iteration-1:03d}" / "snapshot.json").read_text(encoding="utf-8"))
                prior_id = prior["snapshot_id"]
            result = self._build(workspace, invocation(self.config["task"]["id"], prior_id, "builder", "builder_result.json"))
            write_json(directory / "builder_result.json", result)
            if not isinstance(result, dict) or result.get("status") not in {"completed", "stopped"} or not isinstance(result.get("changed_files"), list) or any(not isinstance(x, str) for x in result["changed_files"]):
                raise ValueError("invalid builder result")
            if result.get("stop_request") is not None and not stop_request(result["stop_request"]):
                raise ValueError("unknown stop request")
            if stop_request(result.get("stop_request")):
                self._move(State.LIMIT_REACHED if result["stop_request"] == "LIMIT_REACHED" else State.BLOCKED, result["stop_request"])
                self._skipped(directory, "builder stop request")
                return
            if result["status"] != "completed":
                raise ValueError("builder stopped without a recognized stop request")
            self._move(State.BUILDER_DONE)
            self._move(State.TESTS_RUNNING)
            test_ok = (workspace / "artifact.txt").is_file()
            write_json(directory / "tests_result.json", {"passed": test_ok, "check": "mock artifact exists"})
            if not test_ok:
                self._move(State.TESTS_FAILED, "mock tests failed")
                self._skipped(directory, "tests failed")
                self._move(State.BLOCKED)
                return
            if self._limit():
                self._skipped(directory, "runtime limit")
                return
            snapshot = freeze(workspace, directory / "snapshot-files", self.config["task"]["id"], self.iteration, result)
            write_json(directory / "snapshot.json", snapshot)
            self._move(State.SNAPSHOT_READY)
            verify(snapshot)
            self._move(State.AUDITOR_RUNNING)
            raw_audit = self.auditor.audit(snapshot, invocation(self.config["task"]["id"], snapshot["snapshot_id"], "auditor", "findings.schema.json"))
            audit = parse_audit(raw_audit, snapshot["snapshot_id"])
            verify(snapshot)
            if self._limit():
                self._skipped(directory, "runtime limit")
                return
            write_json(directory / "audit.json", audit)
            self._move(State.AUDIT_DONE)
            repeated = self.limits.note_findings(audit["findings"])
            if repeated:
                write_json(directory / "triage.json", {"status": "skipped", "reason": "repeated finding"})
                self._move(State.LIMIT_REACHED, "MAX_REPEATED_FINDING: " + ", ".join(repeated))
                return
            if audit["verdict"] == "HUMAN_REVIEW_REQUIRED":
                write_json(directory / "triage.json", {"status": "skipped", "reason": "auditor requested human review"})
                self._move(State.HUMAN_REVIEW_REQUIRED, "audit verdict")
                return
            if audit["verdict"] == "SAFE" and not audit["findings"]:
                write_json(directory / "triage.json", {"status": "skipped", "reason": "no findings"})
                self._move(State.SAFE)
                return
            self._move(State.TRIAGE_RUNNING)
            raw_triage = self.builder.triage(snapshot, audit["findings"], invocation(self.config["task"]["id"], snapshot["snapshot_id"], "triage", "triage.schema.json"))
            triage = parse_triage(raw_triage, snapshot["snapshot_id"], audit["findings"])
            verify(snapshot)
            write_json(directory / "triage.json", triage)
            if self._limit():
                return
            decisions = {item["classification"] for item in triage["decisions"]}
            if "HUMAN_REVIEW_REQUIRED" in decisions or "NEEDS_LIVE_EVIDENCE" in decisions:
                self._move(State.HUMAN_REVIEW_REQUIRED, "triage requires human review")
                return
            if "FALSE_POSITIVE" in decisions:
                if self.limits.max_auditor_reassessments < 1:
                    self._move(State.HUMAN_REVIEW_REQUIRED, "UNRESOLVED_MODEL_DISAGREEMENT")
                    return
                raw_again = self.auditor.reassess(snapshot, audit, triage, invocation(self.config["task"]["id"], snapshot["snapshot_id"], "auditor", "findings.schema.json"))
                again = parse_audit(raw_again, snapshot["snapshot_id"])
                verify(snapshot)
                write_json(directory / "reassessment.json", again)
                if self._limit():
                    return
                if again["verdict"] != "SAFE" or any(f["blocks_current_task"] for f in again["findings"]):
                    self._move(State.HUMAN_REVIEW_REQUIRED, "UNRESOLVED_MODEL_DISAGREEMENT")
                    return
                if decisions == {"FALSE_POSITIVE"}:
                    self._move(State.SAFE)
                    return
            self._move(State.REMEDIATION_REQUIRED)

    def _skipped(self, directory, reason):
        for name in ("tests_result.json", "snapshot.json", "audit.json", "triage.json"):
            path = directory / name
            if not path.exists():
                write_json(path, {"status": "skipped", "reason": reason})
