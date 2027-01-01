"""Bounded, explicit source files for a disposable fixture builder."""

import hashlib
import json
from pathlib import Path, PurePosixPath
import stat

from .attestation import diff


SCHEMA_VERSION = 1


class SourceContextError(ValueError):
    pass


def validate_task_files(paths):
    if not isinstance(paths, list) or not paths:
        raise SourceContextError("builder task files must be a nonempty list")
    normalized = []
    seen = set()
    for raw in paths:
        if not isinstance(raw, str) or not raw or "\\" in raw or ":" in raw:
            raise SourceContextError("invalid builder task path")
        path = PurePosixPath(raw)
        if path.is_absolute() or path.as_posix() != raw or any(part in {".", ".."} for part in raw.split("/")):
            raise SourceContextError("builder task path escapes workspace")
        key = raw.casefold()
        if key in seen:
            raise SourceContextError("duplicate builder task path")
        seen.add(key)
        normalized.append(raw)
    return normalized


def _reject_reparse(path):
    details = path.lstat()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()) or bool(getattr(details, "st_file_attributes", 0) & reparse_flag):
        raise SourceContextError(f"reparse source path: {path}")


def _identity(context):
    payload = {key: context[key] for key in ("schema_version", "task_id", "run_id", "iteration", "workspace")}
    payload["files"] = [{key: item[key] for key in ("schema_version", "relative_path", "canonical_path", "sha256", "size")}
                        for item in context["files"]]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def create_source_context(task, requested_files, *, max_file_bytes, max_total_bytes):
    allowed = validate_task_files(task.get("readable_context_files", task.get("allowed_task_files")))
    requested = validate_task_files(requested_files)
    if set(requested) != set(allowed):
        raise SourceContextError("source context must contain exactly the listed task files")
    if type(max_file_bytes) is not int or type(max_total_bytes) is not int or max_file_bytes < 1 or max_total_bytes < 1:
        raise SourceContextError("invalid source context limits")
    workspace = Path(task["workspace"]).resolve(strict=True)
    _reject_reparse(workspace)
    files = []
    total = 0
    for relative in sorted(requested):
        path = workspace
        for part in PurePosixPath(relative).parts:
            path = path / part
            _reject_reparse(path)
        canonical = path.resolve(strict=True)
        if not canonical.is_relative_to(workspace) or not canonical.is_file():
            raise SourceContextError("source file escaped workspace or is not a regular file")
        before = canonical.stat()
        with canonical.open("rb") as stream:
            raw = stream.read(max_file_bytes + 1)
        after = canonical.stat()
        if len(raw) > max_file_bytes or total + len(raw) > max_total_bytes:
            raise SourceContextError("source context size limit exceeded")
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns) or len(raw) != after.st_size:
            raise SourceContextError("source file changed while being read")
        try:
            content = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SourceContextError("source file is not UTF-8 text") from exc
        if any(ord(char) < 32 and char not in "\t\n\r" for char in content) or "\x7f" in content:
            raise SourceContextError("unexpected binary source content")
        files.append({"schema_version": SCHEMA_VERSION, "relative_path": relative, "canonical_path": str(canonical),
                      "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "text": content})
        total += len(raw)
    context = {"schema_version": SCHEMA_VERSION, "task_id": task["task_id"],
               "run_id": task["run_id"], "iteration": task["iteration"],
               "workspace": str(workspace), "files": files, "total_bytes": total}
    context["source_context_id"] = _identity(context)
    return context


def verify_source_context(context, before_inventory, current_inventory=None):
    if context.get("schema_version") != SCHEMA_VERSION or context.get("source_context_id") != _identity(context):
        raise SourceContextError("source context identity invalid")
    if context["workspace"] != before_inventory["root"]:
        raise SourceContextError("source context workspace identity changed")
    inventory_files = {item["path"]: item for item in before_inventory["files"]}
    for item in context["files"]:
        if item.get("schema_version") != SCHEMA_VERSION:
            raise SourceContextError("source context file schema version invalid")
        prior = inventory_files.get(item["relative_path"])
        if prior is None or any(prior[key] != item[other] for key, other in
                                (("canonical_path", "canonical_path"), ("sha256", "sha256"), ("size", "size"))):
            raise SourceContextError(f"source context differs from pre-execution inventory: {item['relative_path']}")
        if hashlib.sha256(item["text"].encode("utf-8")).hexdigest() != item["sha256"]:
            raise SourceContextError("source context text/hash mismatch")
    if current_inventory is not None and diff(before_inventory, current_inventory):
        raise SourceContextError("workspace changed after source context creation")
    return True
