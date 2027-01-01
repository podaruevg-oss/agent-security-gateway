"""Codex preview plus explicitly bounded disposable-fixture execution."""

from pathlib import Path
import json

from harness.child_environment import sanitized_child_environment
from harness.process_runner import run_process_tree
from harness.runtime_diagnostics import resolve_executable
from harness.workspace_lock import BUILDER


class CodexCLI:
    def __init__(self, executable="codex", model=None, enabled=False, mode="DISABLED"):
        if mode not in {"DISABLED", "COMMAND_PREVIEW", "FIXTURE_EXECUTION"} or enabled:
            raise ValueError("unsupported Codex execution mode")
        self.executable, self.model, self.mode = executable, model, mode

    def command(self):
        argv = [self.executable, "exec", "--sandbox", "read-only", "--json", "-"]
        if self.model:
            argv += ["--model", self.model]
        return argv

    def preview(self, *, role, snapshot_path, prompt_path, output_path, live_workspace=None, builder_enabled=False):
        if self.mode != "COMMAND_PREVIEW":
            raise RuntimeError("Codex adapter disabled")
        if role not in {"builder", "auditor"}:
            raise ValueError("unsupported role")
        snapshot = Path(snapshot_path).resolve(strict=True)
        if role == "builder" and builder_enabled:
            raise ValueError("real builder execution is unavailable")
        return {"argv": self.command(), "cwd": str(snapshot),
                "prompt_path": str(Path(prompt_path).resolve(strict=True)),
                "expected_output_path": str(Path(output_path).resolve()),
                "permission_mode": "READ_ONLY_PREVIEW", "role": role, "executed": False}

    def invoke(self, prompt, *, cwd, timeout):
        raise RuntimeError("Codex execution is disabled in this pass")

    def fixture_command(self, workspace, output_path):
        if self.mode != "FIXTURE_EXECUTION":
            raise RuntimeError("fixture execution mode is disabled")
        argv = [self.executable, "exec", "--ignore-user-config", "--sandbox", "read-only",
                "--cd", str(workspace), "--skip-git-repo-check", "--ephemeral", "--json",
                "--output-last-message", str(output_path), "-"]
        if self.model:
            argv[2:2] = ["--model", self.model]
        return argv

    @staticmethod
    def bootstrap_protocol(stdout):
        """Recognize one completed read-only Codex JSONL turn with the expected reply."""
        evidence = {"thread_started": False, "turn_started": False,
                    "ready_message": False, "turn_completed": False,
                    "terminal_event": None, "valid": False, "error": None}
        try:
            events = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        except ValueError:
            evidence["error"] = "malformed JSONL"
            return evidence
        if not events or any(not isinstance(item, dict) or not isinstance(item.get("type"), str) for item in events):
            evidence["error"] = "missing or invalid events"
            return evidence
        phase = 0
        for event in events:
            kind = event["type"]
            if kind in {"turn.failed", "error"}:
                evidence["terminal_event"] = kind
                evidence["error"] = kind
                return evidence
            if phase == 0 and kind == "thread.started" and isinstance(event.get("thread_id"), str) and event["thread_id"]:
                evidence["thread_started"] = True
                phase = 1
            elif phase == 1 and kind == "turn.started":
                evidence["turn_started"] = True
                phase = 2
            elif phase == 2 and kind == "item.completed":
                item = event.get("item")
                if isinstance(item, dict) and item.get("type") == "agent_message" and item.get("text") == "READY":
                    evidence["ready_message"] = True
            elif phase == 2 and kind == "turn.completed" and evidence["ready_message"]:
                evidence["turn_completed"] = True
                evidence["terminal_event"] = kind
                phase = 3
            elif phase == 2 and kind in {"item.started", "item.updated"}:
                continue
            else:
                evidence["error"] = "invalid event order or unexpected event"
                return evidence
        evidence["valid"] = all(evidence[key] for key in ("thread_started", "turn_started", "ready_message", "turn_completed"))
        if not evidence["valid"]:
            evidence["error"] = "expected completed READY turn absent"
        return evidence

    @staticmethod
    def process_lifecycle(execution):
        if execution.get("spawn_error"):
            return "SPAWN_FAILED"
        if execution.get("timed_out"):
            if execution.get("cleanup", {}).get("parent_exited_before_cleanup"):
                return "TIMEOUT_AFTER_PARENT_EXIT"
            return "TIMEOUT_CLEANUP"
        if execution.get("returncode") == 0:
            return "EXITED_ZERO"
        if isinstance(execution.get("returncode"), int):
            return "EXITED_NONZERO"
        return "UNKNOWN"

    @staticmethod
    def classify_bootstrap(execution):
        if execution.get("spawn_error"):
            return "CODEX_RUNTIME_ERROR"
        if CodexCLI.bootstrap_protocol(execution.get("stdout") or "")["valid"]:
            return "CODEX_BOOTSTRAP_OK"
        output = (execution.get("stderr") or "") + "\n" + (execution.get("stdout") or "")
        lower = output.lower()
        if "access denied" in lower or "отказано в доступе" in lower or "permission denied" in lower:
            return "CODEX_BOOTSTRAP_BLOCKED"
        if any(term in lower for term in ("authentication", "not logged in", "unauthorized", "sign in", "login required")):
            return "CODEX_AUTH_ERROR"
        if any(term in lower for term in ("invalid config", "config error", "configuration error", "unknown configuration")):
            return "CODEX_CONFIG_ERROR"
        return "CODEX_RUNTIME_ERROR"

    def preflight(self, *, workspace, timeout=30, check_bootstrap=True):
        """Probe runtime from a marked disposable fixture with read-only CLI permissions."""
        executable = resolve_executable(self.executable)
        if executable is None:
            return {"status": "CODEX_RUNTIME_ERROR", "available": False,
                    "bootstrap_ok": False, "reason": "executable unavailable"}
        basic = {"status": "CODEX_AVAILABLE", "available": True,
                 "bootstrap_ok": False, "executable_resolved": executable}
        if not check_bootstrap:
            return basic
        root = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
        target = Path(workspace).resolve(strict=True)
        if target == root or not target.is_relative_to(root):
            raise ValueError("preflight requires a Harness-owned fixture")
        try:
            marker = json.loads((target / ".harness-disposable.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("preflight requires a disposable fixture marker") from exc
        if marker != {"owner": "Harness", "disposable": True}:
            raise ValueError("preflight requires a disposable fixture marker")
        argv = [self.executable, "exec", "--ignore-user-config", "--sandbox", "read-only",
                "--cd", str(target), "--skip-git-repo-check", "--ephemeral", "--json", "-"]
        if self.model:
            argv[2:2] = ["--model", self.model]
        execution = run_process_tree(argv, cwd=target, timeout=timeout,
                                    stdin="Reply READY. Do not use tools or modify files.\n",
                                    env=sanitized_child_environment())
        status = self.classify_bootstrap(execution)
        return {**basic, "status": status, "bootstrap_ok": status == "CODEX_BOOTSTRAP_OK",
                "protocol": self.bootstrap_protocol(execution.get("stdout") or ""),
                "process_lifecycle": self.process_lifecycle(execution),
                "process_success": execution.get("returncode") == 0 and not execution.get("timed_out") and not execution.get("spawn_error"),
                "execution": execution}

    def execute_fixture(self, *, config, lock, prompt_path, output_path):
        if self.mode != "FIXTURE_EXECUTION" or config.get("mode") != "fixture_execution" or config.get("execution_mode") != "FIXTURE_EXECUTION" or config.get("builder_enabled") is not True:
            raise RuntimeError("fixture policy not enabled")
        workspace = Path(config["repository_path"]).resolve(strict=True)
        fixture_root = Path(config["fixture_root"]).resolve(strict=True)
        if workspace == fixture_root or not workspace.is_relative_to(fixture_root) or not fixture_root.is_relative_to(Path(__file__).resolve().parents[1] / "tests" / "fixtures"):
            raise RuntimeError("workspace escaped Harness fixture root")
        if json.loads((workspace / ".harness-disposable.json").read_text(encoding="utf-8")) != {"owner": "Harness", "disposable": True}:
            raise RuntimeError("fixture marker invalid")
        lock.require(BUILDER)
        prompt_file = Path(prompt_path).resolve(strict=True)
        output_file = Path(output_path).resolve()
        run_root = lock.path.parent.resolve(strict=True)
        if not prompt_file.is_relative_to(run_root) or not output_file.is_relative_to(run_root):
            raise RuntimeError("builder prompt/output escaped run directory")
        return run_process_tree(self.fixture_command(workspace, output_file), cwd=workspace,
                                timeout=config["builder_timeout"], stdin=prompt_file.read_text(encoding="utf-8"),
                                env=sanitized_child_environment())
