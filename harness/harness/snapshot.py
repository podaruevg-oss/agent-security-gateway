"""Copy and hash a quiet workspace before audit; reject links and mutation."""

import hashlib
import json
from pathlib import Path
import shutil
from datetime import datetime, timezone
from fnmatch import fnmatch


class SnapshotChanged(RuntimeError):
    pass


def _is_link(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _inventory(root):
    entries = []
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if _is_link(path):
            raise ValueError(f"symlink/reparse entry forbidden: {relative}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f"non-file entry forbidden: {relative}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append({"file": relative, "sha256": digest, "size": path.stat().st_size})
    return entries


def freeze(workspace, destination, task_id, iteration, builder_result):
    source = Path(workspace).resolve(strict=True)
    target = Path(destination)
    if target.exists():
        raise FileExistsError(target)
    if target.resolve().is_relative_to(source):
        raise ValueError("snapshot cannot be inside workspace")
    before = _inventory(source)
    shutil.copytree(source, target, symlinks=True)
    after = _inventory(source)
    copied = _inventory(target)
    if before != after or before != copied:
        shutil.rmtree(target)
        raise SnapshotChanged("source changed during snapshot copy")
    identity_input = json.dumps({"task_id": task_id, "files": copied}, sort_keys=True, separators=(",", ":"))
    identity = hashlib.sha256(identity_input.encode("utf-8")).hexdigest()
    return {"schema_version": 1, "snapshot_id": identity, "task_id": task_id,
            "iteration": iteration, "builder_result": builder_result,
            "files": copied, "snapshot_path": str(target.resolve())}


def verify(snapshot):
    actual = _inventory(Path(snapshot["snapshot_path"]))
    identity_input = json.dumps({"task_id": snapshot["task_id"], "files": actual}, sort_keys=True, separators=(",", ":"))
    identity = hashlib.sha256(identity_input.encode("utf-8")).hexdigest()
    if actual != snapshot["files"] or identity != snapshot["snapshot_id"]:
        raise SnapshotChanged("frozen snapshot changed")
    return True


def _matches(relative, patterns):
    parts = relative.parts
    name = relative.as_posix()
    for pattern in patterns:
        if pattern == "**/*" or fnmatch(name, pattern):
            return True
        if "/" not in pattern and any(fnmatch(part, pattern) for part in parts):
            return True
    return False


def _selected_inventory(root, include, exclude):
    entries = []
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        relative = path.relative_to(root)
        if _matches(relative, exclude):
            continue
        if _is_link(path):
            raise ValueError(f"unsupported repository link: {relative}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f"unsupported repository entry: {relative}")
        if not _matches(relative, include):
            continue
        raw = path.read_bytes()
        entries.append({"file": relative.as_posix(), "sha256": hashlib.sha256(raw).hexdigest(),
                        "size": len(raw)})
    return entries


def freeze_repository(repository, destination, task_id, iteration, include, exclude):
    source = Path(repository).resolve(strict=True)
    target = Path(destination)
    if target.exists() or target.resolve().is_relative_to(source):
        raise ValueError("snapshot destination exists or overlaps repository")
    before = _selected_inventory(source, include, exclude)
    target.mkdir(parents=True)
    for item in before:
        relative = Path(item["file"])
        output = target / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, output, follow_symlinks=False)
    after = _selected_inventory(source, include, exclude)
    copied = _inventory(target)
    if before != after or before != copied:
        raise SnapshotChanged("repository changed during snapshot copy")
    identity_data = {"task_id": task_id, "source_repository": str(source),
                     "include": include, "exclude": exclude, "files": copied}
    identity = hashlib.sha256(json.dumps(identity_data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"schema_version": 1, "snapshot_id": identity, "task_id": task_id,
            "iteration": iteration, "source_repository": str(source),
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "include": include, "exclude": exclude, "files": copied,
            "snapshot_path": str(target.resolve())}


def verify_repository(snapshot):
    copied = _inventory(Path(snapshot["snapshot_path"]))
    identity_data = {"task_id": snapshot["task_id"], "source_repository": snapshot["source_repository"],
                     "include": snapshot["include"], "exclude": snapshot["exclude"], "files": copied}
    identity = hashlib.sha256(json.dumps(identity_data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if copied != snapshot["files"] or identity != snapshot["snapshot_id"]:
        raise SnapshotChanged("repository snapshot identity mismatch")
    return True
