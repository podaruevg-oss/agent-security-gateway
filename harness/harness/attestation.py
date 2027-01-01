"""Independent before/after file inventory for disposable fixture execution."""

import hashlib
import os
from pathlib import Path
import stat


class AttestationError(ValueError):
    pass


def _reparse(path):
    details = path.lstat()
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()) or bool(getattr(details, "st_file_attributes", 0) & flag)


def inventory(root, *, exclude_roots=()):
    base = Path(root)
    if _reparse(base):
        raise AttestationError(f"reparse root: {base}")
    canonical = base.resolve(strict=True)
    if not canonical.is_dir():
        raise AttestationError("inventory root is not a directory")
    excluded = {Path(p).resolve(strict=True) for p in exclude_roots}
    root_stat = canonical.stat()
    files = []
    directories = []

    def visit(directory):
        for item in sorted(os.scandir(directory), key=lambda e: e.name):
            path = Path(item.path)
            if path.resolve(strict=True) in excluded:
                continue
            if _reparse(path):
                raise AttestationError(f"reparse entry: {path}")
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(canonical):
                raise AttestationError(f"path escapes inventory root: {path}")
            if item.is_dir(follow_symlinks=False):
                directories.append({"path": path.relative_to(canonical).as_posix(),
                                    "canonical_path": str(resolved), "mode": stat.S_IMODE(path.stat().st_mode),
                                    "sha256": None})
                visit(path)
            elif item.is_file(follow_symlinks=False):
                raw = path.read_bytes()
                files.append({"path": path.relative_to(canonical).as_posix(),
                              "canonical_path": str(resolved), "sha256": hashlib.sha256(raw).hexdigest(),
                              "size": len(raw), "mode": stat.S_IMODE(path.stat().st_mode)})
            else:
                raise AttestationError(f"unsupported entry: {path}")

    visit(canonical)
    return {"root": str(canonical), "device": root_stat.st_dev, "inode": root_stat.st_ino,
            "files": files, "directories": directories}


def diff(before, after):
    if (before["root"], before["device"], before["inode"]) != (after["root"], after["device"], after["inode"]):
        raise AttestationError("workspace canonical identity drift")
    old = {item["path"]: item for item in before["files"] + before.get("directories", [])}
    new = {item["path"]: item for item in after["files"] + after.get("directories", [])}
    changes = []
    for path in sorted(old.keys() | new.keys()):
        if path not in old:
            kind = "CREATED"
        elif path not in new:
            kind = "DELETED"
        elif any(old[path][field] != new[path][field] for field in ("sha256", "canonical_path", "mode")) or ("size" in old[path]) != ("size" in new[path]):
            kind = "MODIFIED"
        else:
            continue
        changes.append({"kind": kind, "path": path,
                        "before_sha256": old[path]["sha256"] if path in old else None,
                        "after_sha256": new[path]["sha256"] if path in new else None})
    return changes


def attest(workspace, before, observe_before, observe_roots):
    after = inventory(workspace)
    changes = diff(before, after)
    violations = []
    base = Path(before["root"])
    for item in changes:
        path = (base / item["path"]).resolve()
        if not path.is_relative_to(base):
            violations.append(f"changed path escaped fixture: {item['path']}")
    observe_after = {}
    for root in observe_roots:
        current = inventory(root, exclude_roots=(workspace,))
        observe_after[str(Path(root).resolve(strict=True))] = current
        prior = observe_before[str(Path(root).resolve(strict=True))]
        if diff(prior, current):
            violations.append(f"observed files changed outside fixture workspace: {root}")
    return {"valid": not violations, "before": before, "after": after,
            "changes": changes, "observe_before": observe_before,
            "observe_after": observe_after, "violations": violations}
