"""Builder prompt contract and independently checked acceptance evidence."""

import hashlib
import json
from pathlib import Path

from .contracts import ContractError
from .config import PROTECTED


RESULT_CONTRACT = {"schema_version": 1, "schema": "schemas/builder_result.schema.json",
                   "fields": ["schema_version", "task_id", "summary", "claimed_changes", "proposed_changes"]}


def make_task(config, run_id, iteration):
    workspace = str(Path(config["repository_path"]).resolve(strict=True))
    return {"task_id": config["task"]["id"], "run_id": run_id, "iteration": iteration,
            "workspace": workspace, "allowed_write_root": workspace,
            "forbidden_roots": [str(Path(p)) for p in config["allowed_write_roots"] if str(Path(p)) != workspace] + [str(p) for p in PROTECTED],
            "allowed_task_files": config["builder_task_files"],
            "readable_context_files": config["builder_context_files"],
            "allowed_operations": ["use supplied source context", "return complete UTF-8 file replacements as proposed_changes"],
            "forbidden_operations": ["write files", "make workspace writable", "propose changes to readable-only files", "change unlisted files", "shell-read supplied files", "run tests", "elevate", "modify services or ACLs", "browser automation", "change Harness workflow state"],
            "acceptance_criteria": config["acceptance_criteria"],
            "expected_result_contract": RESULT_CONTRACT,
            "description": config["task"]["description"]}


def render_prompt(task, source_context):
    template = (Path(__file__).resolve().parents[1] / "prompts" / "fixture_builder.md").read_text(encoding="utf-8")
    return (template + "\n\nBuilder task contract (JSON):\n" + json.dumps(task, indent=2, sort_keys=True) +
            "\n\nAuthoritative initial source context (JSON):\n" + json.dumps(source_context, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def parse_model_result(path, task_id, *, max_bytes=8388608):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ContractError("duplicate builder result key")
            value[key] = item
        return value
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ContractError("builder result size limit exceeded")
        data = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique)
    except (OSError, ValueError, UnicodeError) as exc:
        raise ContractError("malformed or missing builder result") from exc
    if not isinstance(data, dict) or set(data) != set(RESULT_CONTRACT["fields"]):
        raise ContractError("builder result fields mismatch")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1 or data["task_id"] != task_id:
        raise ContractError("builder result version or task mismatch")
    if not isinstance(data["summary"], str) or not data["summary"].strip() or not isinstance(data["claimed_changes"], list) or any(not isinstance(p, str) for p in data["claimed_changes"]) or not isinstance(data["proposed_changes"], list):
        raise ContractError("invalid builder result values")
    return data


def acceptance_evidence(criteria, workspace, tests_result):
    base = Path(workspace).resolve(strict=True)
    commands = {item["id"]: item for item in tests_result.get("commands", [])}
    evidence = []
    for item in criteria:
        if item["type"] == "test_pass":
            result = commands.get(item["id"])
            passed = result is not None and result["returncode"] == 0 and not result["timed_out"]
            evidence.append({"criterion": item, "passed": passed,
                             "evidence": {"returncode": result["returncode"] if result else None}})
        else:
            path = (base / item["path"]).resolve()
            if not path.is_relative_to(base) or not path.is_file() or path.is_symlink():
                passed, digest = False, None
            else:
                raw = path.read_bytes()
                passed = item["text"] in raw.decode("utf-8", errors="replace")
                digest = hashlib.sha256(raw).hexdigest()
            evidence.append({"criterion": item, "passed": passed,
                             "evidence": {"file_sha256": digest}})
    return evidence
