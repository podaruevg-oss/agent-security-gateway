"""Credential-free process environment and Codex bootstrap diagnostics."""

import hashlib
import os
from pathlib import Path
import shutil
import re


PATH_VARIABLES = ("CODEX_HOME", "TEMP", "TMP", "USERPROFILE", "HOME", "APPDATA",
                  "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_STATE_HOME")
SECRET_VARIABLES = ("OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_API_KEY")


def redact_text(value, environ=None):
    """Remove credential values and common token forms from persisted output."""
    values = os.environ if environ is None else environ
    result = value or ""
    for name in SECRET_VARIABLES:
        secret = values.get(name)
        if secret:
            result = result.replace(secret, "[REDACTED]")
    result = re.sub(r"(?i)(bearer\s+)\S+", r"\1[REDACTED]", result)
    result = re.sub(r"(?i)((?:api[_-]?key|access[_-]?token|authorization)\s*[:=]\s*)\S+", r"\1[REDACTED]", result)
    result = re.sub(r"\bsk-[A-Za-z0-9_-]{16,}\b", "[REDACTED]", result)
    return result


def safe_environment(environ=None):
    values = os.environ if environ is None else environ
    paths = {name: redact_text(values.get(name), values) if values.get(name) else None for name in PATH_VARIABLES}
    codex_home = paths["CODEX_HOME"]
    state = {}
    if codex_home:
        root = Path(codex_home)
        for name, path in {"home": root, "config": root / "config.toml",
                           "auth": root / "auth.json", "tmp": root / "tmp",
                           "arg0": root / "tmp" / "arg0", "sessions": root / "sessions"}.items():
            state[name] = {"path": str(path), "exists": path.exists(),
                           "is_dir": path.is_dir(), "write_access_hint": os.access(path, os.W_OK) if path.exists() else None}
    return {"path_variables": paths,
            "secret_variable_present": {name: bool(values.get(name)) for name in SECRET_VARIABLES},
            "path_sha256": hashlib.sha256(values.get("PATH", "").encode("utf-8")).hexdigest(),
            "codex_state_paths": state}


def resolve_executable(executable):
    found = shutil.which(executable)
    return str(Path(found).resolve()) if found else None
