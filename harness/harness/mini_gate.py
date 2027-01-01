"""One fixed, fresh-copy mini-inventory fixture gate; no generic repo launcher."""

import json
from pathlib import Path
import shutil
import sys
import uuid

from .attestation import diff, inventory
from .config import PROJECT, load_config
from .source_context import validate_task_files


SOURCE = PROJECT / "tests" / "fixtures" / "mini_inventory_baseline"
INSTANCE_ROOT = PROJECT / "tests" / "fixtures" / "_disposable_runs" / "mini_inventory"
DECLARATION = PROJECT / "mini_inventory.task.json"
PYTHON = sys.executable


class MiniInventoryAuditor:
    """Deterministic mock audit of the frozen mini-repository snapshot."""

    def audit(self, snapshot, context):
        if context.get("role") != "auditor":
            raise ValueError("invalid mini audit role")
        names = {item["file"] for item in snapshot["files"]}
        required = {"inventory/parser.py", "inventory/validator.py", "inventory/service.py"}
        if not required.issubset(names):
            raise ValueError("mini audit snapshot lacks required modules")
        return json.dumps({"schema_version": 2, "snapshot_id": snapshot["snapshot_id"],
                           "verdict": "SAFE", "findings": []})

    def reassess(self, *_):
        raise RuntimeError("mini mock audit has no reassessment path")


def bootstrap_mini(*, instance_id=None, runs_dir=None):
    """Return loaded fixed-policy config and a new copy; never overwrite an instance."""
    declaration = json.loads(DECLARATION.read_text(encoding="utf-8"))
    if set(declaration) != {"task", "readable_context_files", "writable_task_files"}:
        raise ValueError("mini task declaration fields mismatch")
    readable = validate_task_files(declaration["readable_context_files"])
    writable = validate_task_files(declaration["writable_task_files"])
    if not set(writable).issubset(readable) or "README.md" in writable:
        raise ValueError("mini write authority invalid")
    identifier = instance_id or uuid.uuid4().hex
    if not identifier.isalnum():
        raise ValueError("invalid mini instance ID")
    INSTANCE_ROOT.mkdir(parents=True, exist_ok=True)
    target = INSTANCE_ROOT / f"case_{identifier}"
    if target.exists():
        raise FileExistsError(f"mini instance already exists: {target}")
    source_before = inventory(SOURCE)
    shutil.copytree(SOURCE, target, symlinks=True)
    if diff(source_before, inventory(SOURCE)):
        raise ValueError("authoritative mini source changed during bootstrap")
    (target / ".harness-disposable.json").write_text(
        json.dumps({"owner": "Harness", "disposable": True}, sort_keys=True) + "\n", encoding="utf-8")
    data = {"task": declaration["task"], "mode": "fixture_execution", "execution_mode": "FIXTURE_EXECUTION",
            "scenario": "false_positive", "repository_path": str(target),
            "fixture_root": str(INSTANCE_ROOT), "disposable": True,
            "allowed_read_roots": [str(INSTANCE_ROOT)],
            "allowed_write_roots": [str(runs_dir or PROJECT / "runs"), str(target)],
            "attestation_observe_roots": [str(INSTANCE_ROOT)],
            "runs_dir": str(runs_dir or PROJECT / "runs"),
            "test_commands": [{"id": "mini-baseline-tests",
                               "argv": [PYTHON, "-B", "-m", "unittest",
                                        "tests.test_parser.BaselineParserTests",
                                        "tests.test_validator.BaselineValidatorTests",
                                        "tests.test_service.BaselineServiceTests", "-q"],
                               "cwd": "repository", "timeout": 20}],
            "protected_tests": [{"id": "mini-inventory-tests",
                                 "argv": [PYTHON, "-B", "-m", "unittest", "discover", "-s", "tests", "-q"],
                                 "cwd": "repository", "timeout": 20}],
            "protected_test_files": ["tests/test_parser.py", "tests/test_validator.py", "tests/test_service.py"],
            "audit_scope_files": ["inventory/parser.py", "inventory/validator.py", "inventory/service.py"],
            "acceptance_criteria": [{"type": "test_pass", "id": "mini-inventory-tests"}],
            "builder_context_files": readable, "builder_task_files": writable,
            "builder_source_max_file_bytes": 65536, "builder_source_max_total_bytes": 131072,
            "builder_proposal_max_file_bytes": 65536, "builder_proposal_max_total_bytes": 131072,
            "snapshot_include": ["**/*"],
            "snapshot_exclude": [".git", "__pycache__", ".pytest_cache", "runs", "_temp", "build", "dist"],
            "builder_enabled": True, "auditor_enabled": True, "builder_timeout": 180,
            "limits": {"MAX_CYCLES": 1, "MAX_RUNTIME": 360, "MAX_REPEATED_FINDING": 2,
                       "MAX_AUDITOR_REASSESSMENTS": 1}}
    temporary = PROJECT / "_temp"
    temporary.mkdir(exist_ok=True)
    config_path = temporary / f"mini_config_{identifier}.json"
    try:
        config_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        config = load_config(config_path)
    finally:
        config_path.unlink(missing_ok=True)
    return config, target
