"""Bounded subprocess primitive for future CLI adapters (unused by mock runs)."""

import subprocess
import time
from datetime import datetime, timezone
import hashlib
import json
import os
import signal

from .runtime_diagnostics import safe_environment, resolve_executable, redact_text


def run_process(argv, *, cwd, timeout, stdin=None):
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        raise ValueError("argv must be a nonempty string list")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    started = time.monotonic()
    try:
        completed = subprocess.run(argv, cwd=cwd, input=stdin, text=True, encoding="utf-8", errors="replace",
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=timeout, shell=False, check=False)
        return {"returncode": completed.returncode, "stdout": completed.stdout,
                "stderr": completed.stderr, "duration_seconds": round(time.monotonic() - started, 6),
                "timed_out": False}
    except subprocess.TimeoutExpired as exc:
        def decoded(value):
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value or ""
        return {"returncode": None, "stdout": decoded(exc.stdout), "stderr": decoded(exc.stderr),
                "duration_seconds": round(time.monotonic() - started, 6), "timed_out": True}


def run_test_commands(commands, repository, snapshot):
    results = []
    for command in commands:
        cwd = repository if command["cwd"] == "repository" else snapshot
        result = run_process(command["argv"], cwd=cwd, timeout=command["timeout"])
        results.append({"id": command["id"], "argv": command["argv"], "cwd": str(cwd),
                        "timeout": command["timeout"], **result})
        if result["timed_out"] or result["returncode"] != 0:
            break
    return {"passed": len(results) == len(commands) and all(r["returncode"] == 0 and not r["timed_out"] for r in results),
            "commands": results}


def run_test_groups(task_commands, protected_commands, repository, snapshot):
    """Keep oracle results independent of task tests while preserving legacy command evidence."""
    task = run_test_commands(task_commands, repository, snapshot)
    protected = run_test_commands(protected_commands, repository, snapshot)
    return {"passed": task["passed"] and protected["passed"],
            "commands": task["commands"] + protected["commands"],
            "task_tests": task, "protected_tests": protected}


def run_process_tree(argv, *, cwd, timeout, stdin, env=None, redact_output=True, capture_bytes=False):
    """Capture a process and stop its tree on timeout without elevated rights."""
    identity = hashlib.sha256(json.dumps({"argv": argv, "cwd": str(cwd), "stdin_sha256": hashlib.sha256(stdin.encode()).hexdigest()}, sort_keys=True).encode()).hexdigest()
    started = datetime.now(timezone.utc).isoformat()
    tick = time.monotonic()
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    cleanup = {"attempted": False, "method": None, "succeeded": None,
               "parent_exited": None, "tree_confirmed": None, "detail": None,
               "parent_exited_before_cleanup": None, "parent_returncode_before_cleanup": None}
    diagnostics = {"executable_resolved": resolve_executable(argv[0]),
                   "environment": safe_environment(env),
                   "process_start_mode": {"shell": False, "stdin": "pipe", "stdout": "pipe",
                                          "stderr": "pipe", "creationflags": (["CREATE_NEW_PROCESS_GROUP", "CREATE_NO_WINDOW"] if os.name == "nt" else []),
                                          "start_new_session": os.name != "nt", "encoding": "utf-8"}}
    try:
        stream_options = {} if capture_bytes else {"text": True, "encoding": "utf-8", "errors": "replace"}
        process = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   shell=False, creationflags=creationflags,
                                   start_new_session=os.name != "nt", env=env, **stream_options)
    except OSError as exc:
        return {"command_identity": identity, "argv": argv, "cwd": str(cwd),
                "started_utc": started, "ended_utc": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": round(time.monotonic() - tick, 6), "returncode": None,
                "timed_out": False, "stdout": "", "stderr": "", "spawn_error": redact_text(str(exc)),
                "cleanup": cleanup, "diagnostics": diagnostics}
    try:
        stdout, stderr = process.communicate(input=stdin.encode("utf-8") if capture_bytes else stdin, timeout=timeout)
        timed_out = False
        cleanup["parent_exited"] = process.poll() is not None
    except subprocess.TimeoutExpired as first_timeout:
        timed_out = True
        cleanup["attempted"] = True
        cleanup["parent_returncode_before_cleanup"] = process.poll()
        cleanup["parent_exited_before_cleanup"] = cleanup["parent_returncode_before_cleanup"] is not None
        partial_stdout = first_timeout.stdout or (b"" if capture_bytes else "")
        partial_stderr = first_timeout.stderr or (b"" if capture_bytes else "")
        if os.name == "nt" and process.poll() is None:
            try:
                result = subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, shell=False, timeout=10, check=False)
                cleanup.update({"method": "taskkill-tree", "succeeded": result.returncode == 0,
                                "tree_confirmed": result.returncode == 0,
                                "detail": result.stderr.strip()[:500]})
            except (OSError, subprocess.TimeoutExpired) as exc:
                cleanup.update({"method": "taskkill-tree", "succeeded": False,
                                "tree_confirmed": False, "detail": str(exc)[:500]})
        elif os.name != "nt" and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
                cleanup.update({"method": "kill-process-group", "succeeded": True,
                                "tree_confirmed": True, "detail": ""})
            except OSError as exc:
                cleanup.update({"method": "kill-process-group", "succeeded": False,
                                "tree_confirmed": False, "detail": str(exc)})
        if process.poll() is None:
            try:
                process.kill()
                cleanup["method"] = "process-kill-fallback" if cleanup["method"] is None else cleanup["method"] + "+fallback"
            except OSError as exc:
                cleanup["detail"] = (cleanup["detail"] or "") + f"; fallback failed: {exc}"
        try:
            stdout, stderr = process.communicate(timeout=10)
            cleanup["parent_exited"] = process.poll() is not None
            cleanup["succeeded"] = bool(cleanup["parent_exited"] and cleanup["tree_confirmed"])
        except subprocess.TimeoutExpired:
            stdout, stderr = partial_stdout, partial_stderr
            cleanup["parent_exited"] = process.poll() is not None
            cleanup["succeeded"] = False
    stdout_bytes = stdout if isinstance(stdout, bytes) else stdout.encode("utf-8")
    stderr_bytes = stderr if isinstance(stderr, bytes) else stderr.encode("utf-8")
    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    return {"command_identity": identity, "argv": argv, "cwd": str(cwd),
            "started_utc": started, "ended_utc": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(time.monotonic() - tick, 6), "returncode": process.returncode,
            "timed_out": timed_out, "stdout": redact_text(stdout_text) if redact_output else stdout_text,
            "stderr": redact_text(stderr_text) if redact_output else stderr_text,
            **({"stdout_raw_bytes": stdout_bytes, "stderr_raw_bytes": stderr_bytes} if capture_bytes else {}),
            "spawn_error": None, "cleanup": cleanup, "diagnostics": diagnostics}
