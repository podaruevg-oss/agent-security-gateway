"""Validate untrusted complete-file proposals and apply them inside an attested fixture."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile

from .attestation import diff, inventory


class ProposalError(ValueError):
    pass


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {"path", "expected_before_sha256", "content"}


def _safe_path(root, relative):
    if not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative or "\x00" in relative:
        raise ProposalError("invalid proposal path")
    posix = PurePosixPath(relative)
    if posix.is_absolute() or posix.as_posix() != relative or any(p in {"", ".", ".."} for p in relative.split("/")):
        raise ProposalError("noncanonical or traversing proposal path")
    base = Path(root)
    if base.is_symlink() or _reparse(base):
        raise ProposalError("reparse write root")
    target = base
    for part in posix.parts:
        target = target / part
        if _reparse(target):
            raise ProposalError("reparse proposal path")
    canonical = target.resolve(strict=True)
    if not canonical.is_relative_to(base) or not stat.S_ISREG(target.lstat().st_mode):
        raise ProposalError("proposal target escaped root or is not regular")
    return target, canonical


def _reparse(path):
    info = path.lstat()
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or (hasattr(path, "is_junction") and path.is_junction()) or bool(getattr(info, "st_file_attributes", 0) & flag)


def validate_proposals(proposals, allowed_task_files, root, before, *, max_file_bytes, max_total_bytes):
    """Validate the whole set without writing. Return private byte payloads and public evidence."""
    if not isinstance(proposals, list):
        raise ProposalError("proposed_changes must be an array")
    if type(max_file_bytes) is not int or type(max_total_bytes) is not int or min(max_file_bytes, max_total_bytes) < 1:
        raise ProposalError("invalid proposal size limits")
    base = Path(root).resolve(strict=True)
    if before["root"] != str(base):
        raise ProposalError("pre-execution root mismatch")
    allowed = set(allowed_task_files)
    prior = {entry["path"]: entry for entry in before["files"]}
    seen = set()
    total = 0
    validated = []
    evidence = []
    for index, item in enumerate(proposals):
        if not isinstance(item, dict) or set(item) != _FIELDS:
            raise ProposalError(f"proposal {index}: unsupported fields")
        relative, expected, content = (item[key] for key in ("path", "expected_before_sha256", "content"))
        if not isinstance(relative, str) or relative not in allowed:
            raise ProposalError(f"proposal {index}: unlisted target")
        key = relative.casefold()
        if key in seen:
            raise ProposalError(f"proposal {index}: duplicate target")
        seen.add(key)
        if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
            raise ProposalError(f"proposal {index}: invalid SHA-256")
        if not isinstance(content, str):
            raise ProposalError(f"proposal {index}: content must be text")
        if any(ord(c) < 32 and c not in "\t\n\r" for c in content) or "\x7f" in content:
            raise ProposalError(f"proposal {index}: binary-like content")
        try:
            raw = content.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ProposalError(f"proposal {index}: invalid UTF-8 text") from exc
        total += len(raw)
        if len(raw) > max_file_bytes or total > max_total_bytes:
            raise ProposalError(f"proposal {index}: size limit exceeded")
        previous = prior.get(relative)
        if previous is None:
            raise ProposalError(f"proposal {index}: target absent from pre-execution inventory")
        target, canonical = _safe_path(base, relative)
        if str(canonical) != previous["canonical_path"] or expected != previous["sha256"]:
            raise ProposalError(f"proposal {index}: stale or mismatched precondition")
        proposed_hash = hashlib.sha256(raw).hexdigest()
        if proposed_hash == expected:
            raise ProposalError(f"proposal {index}: no-op replacement is not permitted")
        validated.append((relative, target, raw, expected))
        evidence.append({"path": relative, "before_sha256": expected,
                         "proposed_sha256": proposed_hash, "size": len(raw), "decision": "accepted"})
    return validated, evidence


def _replace(target, raw, mode):
    """Stage bytes beside the target, then replace its directory entry."""
    fd, name = tempfile.mkstemp(prefix=".harness-replacement-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, stat.S_IMODE(mode))
        os.replace(name, target)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def apply_proposals(validated, root, before):
    """Reattest immediately before apply; rollback earlier replacements on failure."""
    report = {"status": "not_started", "applied": [], "rollback": {"status": "not_needed", "restored": [], "failures": []}}
    base = Path(root).resolve(strict=True)
    originals = []
    try:
        if diff(before, inventory(base)):
            raise ProposalError("source drift before trusted apply")
        for relative, target, raw, expected in validated:
            current, canonical = _safe_path(base, relative)
            if current != target or str(canonical) != next(e["canonical_path"] for e in before["files"] if e["path"] == relative):
                raise ProposalError("target identity changed before trusted apply")
            original = target.read_bytes()
            if hashlib.sha256(original).hexdigest() != expected:
                raise ProposalError("stale precondition before trusted apply")
            originals.append((relative, target, original, target.stat().st_mode))
        report["status"] = "applying"
        for relative, target, raw, _ in validated:
            mode = next(entry[3] for entry in originals if entry[0] == relative)
            _replace(target, raw, mode)
            report["applied"].append(relative)
        report["status"] = "applied"
    except (OSError, ValueError, StopIteration) as exc:
        report["status"] = "failed"
        report["error"] = f"{type(exc).__name__}: {exc}"
        if report["applied"] or report["status"] == "failed":
            originals_by_path = {entry[0]: entry for entry in originals}
            candidates = []
            for relative, target, original, _ in originals:
                try:
                    if _reparse(target) or not target.is_file() or target.read_bytes() != original:
                        candidates.append(relative)
                except OSError:
                    candidates.append(relative)
            if candidates:
                report["rollback"]["status"] = "attempted"
            for relative in reversed(candidates):
                _, target, original, mode = originals_by_path[relative]
                try:
                    _safe_path(base, relative)
                    _replace(target, original, mode)
                    report["rollback"]["restored"].append(relative)
                except (OSError, ProposalError) as rollback_exc:
                    report["rollback"]["failures"].append({"path": relative, "error": f"{type(rollback_exc).__name__}: {rollback_exc}"})
            if candidates:
                report["rollback"]["status"] = "incomplete" if report["rollback"]["failures"] else "restored"
    return report
