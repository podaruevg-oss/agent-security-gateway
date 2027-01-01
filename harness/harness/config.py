"""External configuration; real-repository mode has no real model execution."""

import json
from pathlib import Path
import hashlib

from .source_context import SourceContextError, validate_task_files


PROJECT = Path(__file__).resolve().parents[1]
PROTECTED = (PROJECT / "_private",)
FIXTURE_AREA = PROJECT / "tests" / "fixtures"
SAFE_EXCLUDES = [".git", "__pycache__", ".pytest_cache", "runs", "_temp", "build", "dist"]


DEFAULT_LIMITS = {
    "MAX_CYCLES": 3,
    "MAX_RUNTIME": 300,
    "MAX_REPEATED_FINDING": 2,
    "MAX_AUDITOR_REASSESSMENTS": 1,
}


def _canonical(raw, base, *, must_exist=False):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("path must be a nonempty string")
    path = Path(raw)
    if ".." in path.parts:
        raise ValueError("path traversal is forbidden")
    result = (path if path.is_absolute() else base / path).resolve(strict=must_exist)
    if must_exist and not result.is_dir():
        raise ValueError(f"repository root is not a directory: {result}")
    return result


def _within(path, roots):
    return any(path == root or path.is_relative_to(root) for root in roots)


def _overlap(a, b):
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _patterns(values, label):
    if not isinstance(values, list) or any(not isinstance(v, str) or not v or Path(v).is_absolute() or ".." in Path(v).parts or "\\" in v for v in values):
        raise ValueError(f"invalid {label} patterns")
    return values


def _commands(values):
    if not isinstance(values, list) or not values:
        raise ValueError("test_commands must be a nonempty list")
    commands = []
    for item in values:
        if not isinstance(item, dict) or set(item) != {"id", "argv", "cwd", "timeout"}:
            raise ValueError("test command requires id, argv, cwd, timeout")
        if not isinstance(item["id"], str) or not item["id"] or not isinstance(item["argv"], list) or not item["argv"] or any(not isinstance(arg, str) or not arg for arg in item["argv"]):
            raise ValueError("invalid test command identity or argv")
        if item["cwd"] not in {"repository", "snapshot"} or type(item["timeout"]) is not int or item["timeout"] < 1:
            raise ValueError("invalid test command cwd or timeout")
        executable = Path(item["argv"][0]).name.lower()
        if executable in {"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "bash", "sh"}:
            raise ValueError("shell wrappers are not allowed in test_commands")
        commands.append(item)
    if len({item["id"] for item in commands}) != len(commands):
        raise ValueError("duplicate test command ID")
    return commands


def _criteria(values):
    if not isinstance(values, list) or not values:
        raise ValueError("acceptance_criteria must be nonempty")
    for item in values:
        if not isinstance(item, dict) or item.get("type") not in {"file_contains", "test_pass"}:
            raise ValueError("unsupported acceptance criterion")
        if item["type"] == "file_contains":
            if set(item) != {"type", "path", "text"} or not isinstance(item["text"], str) or not item["text"]:
                raise ValueError("invalid file_contains criterion")
            if not isinstance(item["path"], str) or not item["path"]:
                raise ValueError("invalid acceptance path")
            path = Path(item["path"])
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("acceptance path escapes fixture")
        elif set(item) != {"type", "id"} or not isinstance(item["id"], str) or not item["id"]:
            raise ValueError("invalid test_pass criterion")
    return values


def config_identity(config):
    payload = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_config(path):
    source = Path(path).resolve()
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config must be an object")
    mode = data.get("mode")
    common = {"task", "mode", "scenario", "limits", "workspace", "runs_dir"}
    real_fields = {"repository_path", "allowed_read_roots", "allowed_write_roots", "test_commands",
                   "snapshot_include", "snapshot_exclude", "builder_enabled", "auditor_enabled",
                   "execution_mode", "fixture_root", "disposable", "attestation_observe_roots",
                   "acceptance_criteria", "builder_timeout", "codex_model", "builder_task_files",
                   "builder_source_max_file_bytes", "builder_source_max_total_bytes",
                   "builder_proposal_max_file_bytes", "builder_proposal_max_total_bytes",
                   "builder_context_files", "protected_tests", "protected_test_files", "audit_scope_files",
                   "auditor_backend", "claude_model", "claude_timeout", "claude_expected_model",
                   "claude_allowed_reported_models", "claude_allowed_model_families", "claude_version_required"}
    if set(data) - (common if mode == "mock" else common | real_fields):
        raise ValueError("unknown config fields")
    task = data.get("task")
    if not isinstance(task, dict) or not isinstance(task.get("id"), str) or not task["id"].strip() or not isinstance(task.get("description"), str):
        raise ValueError("task requires id and description")
    if set(task) != {"id", "description"}:
        raise ValueError("task permits only id and description")
    if mode not in {"mock", "repository_dry_run", "fixture_execution"}:
        raise ValueError("unsupported mode")
    scenario = data.get("scenario", "safe")
    if scenario not in {"safe", "remediate", "blocked", "disagree", "false_positive"}:
        raise ValueError("unsupported mock scenario")
    if not isinstance(data.get("limits", {}), dict):
        raise ValueError("limits must be an object")
    limits = DEFAULT_LIMITS | data.get("limits", {})
    if set(limits) != set(DEFAULT_LIMITS) or any(type(v) is not int or v < (0 if k == "MAX_AUDITOR_REASSESSMENTS" else 1) for k, v in limits.items()):
        raise ValueError("limits must be positive integers, except reassessments may be zero")
    if limits["MAX_AUDITOR_REASSESSMENTS"] > 1:
        raise ValueError("v0.1 permits at most one auditor reassessment")
    runs_dir = _canonical(data.get("runs_dir", "runs"), source.parent)
    if not runs_dir.is_relative_to(PROJECT) or any(_overlap(runs_dir, p) for p in PROTECTED):
        raise ValueError("runs_dir must be inside Harness and outside protected paths")
    if mode == "mock":
        workspace = _canonical(data.get("workspace", "mock_workspace"), source.parent)
        if not workspace.is_relative_to(PROJECT):
            raise ValueError("workspace must remain inside Harness")
        if _overlap(workspace, runs_dir):
            raise ValueError("workspace and runs_dir must be separate")
        return {"task": task, "mode": mode, "scenario": scenario, "limits": limits,
                "workspace": str(workspace), "runs_dir": str(runs_dir)}
    if "workspace" in data:
        raise ValueError("repository modes use repository_path, not workspace")
    repository = _canonical(data.get("repository_path"), source.parent, must_exist=True)
    read_roots = [_canonical(p, source.parent, must_exist=True) for p in data.get("allowed_read_roots", [])]
    write_roots = [_canonical(p, source.parent) for p in data.get("allowed_write_roots", [])]
    if not read_roots or not _within(repository, read_roots):
        raise ValueError("repository escapes allowed_read_roots")
    if any(any(_overlap(root, p) for p in PROTECTED) for root in read_roots):
        raise ValueError("read root overlaps protected path")
    if any(_overlap(repository, p) for p in PROTECTED) or _overlap(repository, runs_dir):
        raise ValueError("repository overlaps a protected or run location")
    if any(not p.is_relative_to(PROJECT) or any(_overlap(p, q) for q in PROTECTED) for p in write_roots):
        raise ValueError("write roots must stay inside Harness")
    if not write_roots or not _within(runs_dir, write_roots):
        raise ValueError("runs_dir escapes allowed_write_roots")
    if mode == "repository_dry_run" and any(_overlap(repository, p) for p in write_roots):
        raise ValueError("repository overlaps a write root")
    commands = _commands(data.get("test_commands"))
    protected = _commands(data["protected_tests"]) if data.get("protected_tests") else []
    if "protected_tests" in data and not isinstance(data["protected_tests"], list):
        raise ValueError("protected_tests must be an array")
    if len({item["id"] for item in commands + protected}) != len(commands) + len(protected):
        raise ValueError("duplicate task/protected test command ID")
    if any(c["cwd"] == "repository" for c in commands + protected) and not repository.is_relative_to(PROJECT):
        raise ValueError("live repository test cwd is limited to disposable Harness repositories")
    include = _patterns(data.get("snapshot_include", ["**/*"]), "snapshot_include")
    exclude = _patterns(data.get("snapshot_exclude", SAFE_EXCLUDES), "snapshot_exclude")
    if type(data.get("auditor_enabled", True)) is not bool:
        raise ValueError("auditor_enabled must be boolean")
    auditor_backend = data.get("auditor_backend", "mock")
    if auditor_backend not in {"mock", "claude_read_only"}:
        raise ValueError("unsupported auditor_backend")
    if auditor_backend == "claude_read_only" and (mode != "fixture_execution" or data.get("auditor_enabled", True) is not True):
        raise ValueError("real Claude audit requires enabled disposable fixture execution")
    claude_model = data.get("claude_model", "haiku")
    if not isinstance(claude_model, str) or not claude_model.strip() or len(claude_model) > 100:
        raise ValueError("invalid claude_model")
    claude_timeout = data.get("claude_timeout", 120)
    if type(claude_timeout) is not int or not 1 <= claude_timeout <= 600:
        raise ValueError("invalid claude_timeout")
    expected_model = data.get("claude_expected_model", claude_model)
    allowed_models = data.get("claude_allowed_reported_models", [])
    allowed_families = data.get("claude_allowed_model_families", [])
    if not isinstance(expected_model, str) or not expected_model.strip() or len(expected_model) > 100:
        raise ValueError("invalid claude_expected_model")
    if any(not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() or len(x) > 100 or "*" in x for x in items)
           for items in (allowed_models, allowed_families)):
        raise ValueError("invalid Claude reported-model policy")
    if ("claude_expected_model" in data) and (allowed_models or allowed_families):
        raise ValueError("choose exact expected model or permitted reported models/families")
    if type(data.get("claude_version_required", False)) is not bool:
        raise ValueError("claude_version_required must be boolean")
    execution_mode = data.get("execution_mode", "DISABLED")
    if execution_mode not in {"DISABLED", "COMMAND_PREVIEW", "FIXTURE_EXECUTION"}:
        raise ValueError("unsupported execution_mode")
    if type(data.get("builder_enabled", False)) is not bool:
        raise ValueError("builder_enabled must be boolean")
    if mode == "repository_dry_run" and (data.get("builder_enabled", False) or execution_mode == "FIXTURE_EXECUTION"):
        raise ValueError("real repository builder execution is disabled")
    result = {"task": task, "mode": mode, "scenario": scenario, "limits": limits,
            "runs_dir": str(runs_dir), "repository_path": str(repository),
            "allowed_read_roots": [str(p) for p in read_roots],
            "allowed_write_roots": [str(p) for p in write_roots],
            "test_commands": commands, "protected_tests": protected,
            "snapshot_include": include, "snapshot_exclude": exclude,
            "builder_enabled": data.get("builder_enabled", False),
            "auditor_enabled": data.get("auditor_enabled", True), "execution_mode": execution_mode,
            "auditor_backend": auditor_backend, "claude_model": claude_model, "claude_timeout": claude_timeout,
            "claude_expected_model": None if allowed_models or allowed_families else expected_model,
            "claude_allowed_reported_models": allowed_models,
            "claude_allowed_model_families": allowed_families,
            "claude_version_required": data.get("claude_version_required", False)}
    if mode == "repository_dry_run":
        try:
            result["audit_scope_files"] = validate_task_files(data["audit_scope_files"]) if data.get("audit_scope_files") else None
        except SourceContextError as exc:
            raise ValueError(str(exc)) from exc
        result["protected_test_files"] = []
    if mode == "repository_dry_run":
        return result
    fixture_root = _canonical(data.get("fixture_root"), source.parent, must_exist=True)
    if not fixture_root.is_relative_to(FIXTURE_AREA) or repository == fixture_root or not repository.is_relative_to(fixture_root):
        raise ValueError("target must be a child of a Harness test fixture root")
    if execution_mode != "FIXTURE_EXECUTION" or data.get("builder_enabled") is not True or data.get("disposable") is not True:
        raise ValueError("fixture execution requires explicit mode, builder_enabled, disposable")
    marker = repository / ".harness-disposable.json"
    try:
        metadata = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("disposable fixture marker missing or invalid") from exc
    if metadata != {"owner": "Harness", "disposable": True}:
        raise ValueError("disposable fixture marker mismatch")
    if repository not in write_roots or any(_overlap(repository, p) and p != repository for p in write_roots):
        raise ValueError("fixture workspace must be an exact allowed write root")
    if any(command["cwd"] != "repository" for command in commands + protected):
        raise ValueError("fixture tests must run in the disposable repository before snapshot")
    observe = [_canonical(p, source.parent, must_exist=True) for p in data.get("attestation_observe_roots", [str(fixture_root)])]
    if any(not p.is_relative_to(FIXTURE_AREA) or _overlap(p, runs_dir) for p in observe):
        raise ValueError("attestation observe roots must stay in fixture area")
    criteria = _criteria(data.get("acceptance_criteria"))
    command_ids = {command["id"] for command in commands + protected}
    if any(item["type"] == "test_pass" and item["id"] not in command_ids for item in criteria):
        raise ValueError("acceptance criterion references unknown test")
    timeout = data.get("builder_timeout", 180)
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ValueError("builder_timeout must be 1..600 seconds")
    model = data.get("codex_model")
    if model is not None and (not isinstance(model, str) or not model.strip()):
        raise ValueError("codex_model must be a nonempty string")
    try:
        task_files = validate_task_files(data.get("builder_task_files"))
        context_files = validate_task_files(data.get("builder_context_files", task_files))
        audit_scope = validate_task_files(data["audit_scope_files"]) if data.get("audit_scope_files") else None
        protected_files = validate_task_files(data["protected_test_files"]) if protected else []
    except SourceContextError as exc:
        raise ValueError(str(exc)) from exc
    if {path.casefold() for path in task_files} & {path.casefold() for path in protected_files}:
        raise ValueError("protected test files cannot be builder task files")
    if not set(task_files).issubset(context_files):
        raise ValueError("writable task files must be included in readable context")
    for relative in protected_files:
        candidate = repository / relative
        if candidate.is_symlink() or not candidate.is_file() or not candidate.resolve(strict=True).is_relative_to(repository):
            raise ValueError("protected test file must be an existing regular fixture file")
    max_file = data.get("builder_source_max_file_bytes", 65536)
    max_total = data.get("builder_source_max_total_bytes", 131072)
    if type(max_file) is not int or type(max_total) is not int or not 1 <= max_file <= 1048576 or not 1 <= max_total <= 4194304:
        raise ValueError("invalid builder source context limits")
    proposal_file = data.get("builder_proposal_max_file_bytes", max_file)
    proposal_total = data.get("builder_proposal_max_total_bytes", max_total)
    if type(proposal_file) is not int or type(proposal_total) is not int or not 1 <= proposal_file <= 1048576 or not 1 <= proposal_total <= 4194304:
        raise ValueError("invalid builder proposal limits")
    result.update({"fixture_root": str(fixture_root), "disposable": True,
                   "attestation_observe_roots": [str(p) for p in observe],
                   "acceptance_criteria": criteria, "builder_timeout": timeout,
                   "codex_model": model, "builder_task_files": task_files,
                   "builder_context_files": context_files,
                   "audit_scope_files": audit_scope,
                   "protected_test_files": protected_files,
                   "builder_source_max_file_bytes": max_file,
                   "builder_source_max_total_bytes": max_total,
                   "builder_proposal_max_file_bytes": proposal_file,
                   "builder_proposal_max_total_bytes": proposal_total})
    return result
