"""Run-scoped role ownership; existing or invalid locks always fail closed."""

import json
import os
from pathlib import Path
import uuid


UNLOCKED = "UNLOCKED"
BUILDER = "BUILDER_OWNS_WORKSPACE"
FREEZE = "SNAPSHOT_FREEZE"
AUDITOR = "AUDITOR_READ_ONLY"
OWNERS = {BUILDER, FREEZE, AUDITOR}
NEXT = {BUILDER: {FREEZE}, FREEZE: {AUDITOR}, AUDITOR: set()}


class WorkspaceLockError(RuntimeError):
    pass


class WorkspaceLock:
    def __init__(self, path, run_id, iteration):
        self.path = Path(path)
        self.run_id = run_id
        self.iteration = iteration
        self.nonce = None

    def _read(self):
        if not self.path.exists():
            return None
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise WorkspaceLockError("invalid lock metadata") from exc
        if not isinstance(value, dict) or set(value) != {"schema_version", "run_id", "iteration", "owner", "nonce"}:
            raise WorkspaceLockError("invalid lock metadata")
        if type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["run_id"] != self.run_id or type(value["iteration"]) is not int or value["iteration"] != self.iteration or not isinstance(value["owner"], str) or value["owner"] not in OWNERS or not isinstance(value["nonce"], str) or len(value["nonce"]) != 32:
            raise WorkspaceLockError("stale or mismatched lock metadata")
        if self.nonce is not None and value["nonce"] != self.nonce:
            raise WorkspaceLockError("lock identity changed")
        return value

    def state(self):
        value = self._read()
        return value["owner"] if value else UNLOCKED

    def acquire(self, owner=BUILDER):
        if owner not in {BUILDER, FREEZE}:
            raise WorkspaceLockError("invalid initial owner")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        value = {"schema_version": 1, "run_id": self.run_id, "iteration": self.iteration,
                 "owner": owner, "nonce": uuid.uuid4().hex}
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            self._read()  # distinguish malformed/stale metadata; never steal a lock
            raise WorkspaceLockError("workspace already owned") from exc
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
        self.nonce = value["nonce"]

    def transition(self, expected, target):
        value = self._read()
        if value is None or value["owner"] != expected or target not in NEXT.get(expected, set()):
            raise WorkspaceLockError(f"invalid role transition {expected} -> {target}")
        value["owner"] = target
        temporary = self.path.with_name(self.path.name + "." + self.nonce + ".tmp")
        temporary.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self.path)

    def require(self, owner):
        if self.state() != owner:
            raise WorkspaceLockError(f"workspace owned by {self.state()}, expected {owner}")

    def release(self, expected):
        self.require(expected)
        self.path.unlink()
