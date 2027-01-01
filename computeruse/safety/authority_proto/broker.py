"""Untrusted request client used only by Phase-2 process tests."""

import argparse
import json
import msvcrt
import os
import struct
import subprocess
import sys
import time
from pathlib import Path
from .protocol import encode, read, write
from .win32 import (PROCESS_CREATE_PROCESS, PROCESS_CREATE_THREAD,
                    PROCESS_DUP_HANDLE, PROCESS_SUSPEND_RESUME,
                    PROCESS_QUERY_INFORMATION,
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    PROCESS_TERMINATE, PROCESS_VM_OPERATION,
                    PROCESS_VM_READ, PROCESS_VM_WRITE, WRITE_DAC, WRITE_OWNER,
                    duplicate_handle_probe, file_write_probe, handle,
                    open_process_denied, open_process_probe,
                    process_token_theft_probe, self_creation_identity)

RIGHTS_TO_PROBE = {
    "PROCESS_DUP_HANDLE": PROCESS_DUP_HANDLE,
    "PROCESS_VM_WRITE": PROCESS_VM_WRITE,
    "PROCESS_VM_OPERATION": PROCESS_VM_OPERATION,
    "PROCESS_CREATE_THREAD": PROCESS_CREATE_THREAD,
    "PROCESS_CREATE_PROCESS": PROCESS_CREATE_PROCESS,
    "PROCESS_SUSPEND_RESUME": PROCESS_SUSPEND_RESUME,
    "PROCESS_QUERY_INFORMATION": PROCESS_QUERY_INFORMATION,
    "PROCESS_QUERY_LIMITED_INFORMATION": PROCESS_QUERY_LIMITED_INFORMATION,
    "PROCESS_TERMINATE": PROCESS_TERMINATE,
    "WRITE_DAC": WRITE_DAC,
    "WRITE_OWNER": WRITE_OWNER,
}


def _lookalike(generation, *, broad=False, direct=False,
               malformed=False, copied_release=None):
    """Self-minted child can only write to its own fake report pipe."""
    from .protocol import canonical_action, digest
    from .win32 import creation_identity
    action = canonical_action({"op": "record-denial", "args": ["lookalike"]})
    rel_r, rel_w = os.pipe()
    rep_r, rep_w = os.pipe()
    child = None
    try:
        os.set_handle_inheritable(handle(rel_r), True)
        os.set_handle_inheritable(handle(rep_w), True)
        if direct:
            from .child import run as direct_child_entry
            pid, birth = os.getpid(), self_creation_identity()
        else:
            startup = None
            if not broad:
                startup = subprocess.STARTUPINFO()
                startup.lpAttributeList = {
                    "handle_list": [handle(rel_r), handle(rep_w)]}
            child = subprocess.Popen([
                sys._base_executable, "-m", "safety.authority_proto.child",
                "--release-handle", str(handle(rel_r)),
                "--report-handle", str(handle(rep_w)),
                "--action-hex", action.hex(), "--generation", generation,
                "--request-id", "forged"], close_fds=not broad,
                startupinfo=startup, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            pid, birth = child.pid, creation_identity(child._handle)
        release = copied_release or {"type": "release", "pid": pid,
                                     "birth": birth, "generation": generation,
                                     "request_id": "forged", "digest": digest(action)}
        if malformed:
            release = {"type": "release", "token": "self-minted"}
        if not direct:
            os.close(rel_r); rel_r = None
            os.close(rep_w); rep_w = None
        write(rel_w, release)
        os.close(rel_w); rel_w = None
        if direct:
            direct_release = os.dup(rel_r)
            direct_report = os.dup(rep_w)
            exit_code = direct_child_entry(handle(direct_release),
                handle(direct_report), action.hex(), generation, "forged")
            # open_osfhandle takes ownership of duplicated handles.
            os.close(rel_r); rel_r = None
            os.close(rep_w); rep_w = None
        else:
            exit_code = child.wait(timeout=3)
        try:
            local_event = read(rep_r, timeout=0.5)
            accepted = local_event["type"] == "deny-only-record"
        except (EOFError, TimeoutError):
            accepted = False
        return accepted and exit_code == 0, release
    finally:
        for fd in (rel_r, rel_w, rep_r, rep_w):
            if fd is not None:
                try: os.close(fd)
                except OSError: pass
        if child is not None and child.poll() is None:
            child.kill(); child.wait(timeout=3)


def run(request_fd, response_fd, scenario, launcher_pid):
    ready = read(response_fd, timeout=5)
    if ready.get("type") != "ready":
        raise RuntimeError("authority did not become ready")
    generation = ready["generation"]
    if scenario == "hold-request":
        time.sleep(1.0)  # test-only pause for independent IPC thief
    # This is an actual OpenProcess attempt from the untrusted broker process.
    duplication_denied = open_process_denied(ready["authority_pid"])
    result = {"scenario": scenario, "authority_duplication_denied": duplication_denied,
              "launcher_duplication_denied": open_process_denied(launcher_pid),
              "launcher_dacl_rewrite_denied": open_process_denied(
                  launcher_pid, WRITE_DAC),
              "authority_create_process_denied": open_process_denied(
                  ready["authority_pid"], PROCESS_CREATE_PROCESS),
              "authority_vm_denied": open_process_denied(
                  ready["authority_pid"], PROCESS_VM_READ | PROCESS_VM_WRITE),
              "authority_terminate_denied": open_process_denied(
                  ready["authority_pid"], PROCESS_TERMINATE),
              "authority_dacl_rewrite_denied": open_process_denied(
                  ready["authority_pid"], WRITE_DAC),
              "broker_protected_backend_calls": 0}
    result["authority_rights_probe"] = {
        name: open_process_probe(ready["authority_pid"], mask)
        for name, mask in RIGHTS_TO_PROBE.items()}
    result["authority_duplicate_handle_probe"] = duplicate_handle_probe(
        ready["authority_pid"])
    if scenario == "probe-worker":
        result["authority_token_theft_probe"] = process_token_theft_probe(
            ready["authority_pid"])
        result["launcher_token_theft_probe"] = process_token_theft_probe(
            launcher_pid)
        here = Path(__file__).resolve().parent
        result["trusted_file_write_probe"] = {
            name: file_write_probe(here / name) for name in (
                "authority.py", "config.json", "bootstrap.py",
                "launch.py", "win32.py")}
        result["python_binary_write_probe"] = file_write_probe(
            sys._base_executable)
    if scenario in ("lookalike", "direct-entry", "fake-release", "replay",
                    "broad-inheritance", "duplicate-child"):
        local, release = _lookalike(generation,
            broad=scenario == "broad-inheritance",
            direct=scenario == "direct-entry",
            malformed=scenario == "fake-release")
        result["local_deny_only_event"] = local
        if scenario == "replay":
            replayed, _ = _lookalike(generation, copied_release=release)
            result["copied_release_rejected_by_new_child"] = not replayed
        if scenario == "duplicate-child":
            second, _ = _lookalike(generation)
            result["second_local_child_event"] = second
    request = {"type": "request", "id": "r1", "generation": generation,
               "action": {"op": "record-denial", "args": ["canonical"]}}
    if scenario in ("lookalike", "direct-entry", "fake-release", "replay",
                    "broad-inheritance", "duplicate-child"):
        # A self-minted local child is not a canonical Authority request.
        write(request_fd, {"type": "start", "token": "copied"})
    elif scenario == "malformed":
        os.write(request_fd, b"\x00\x01\x00\x00")
    elif scenario == "unsupported-field":
        request["start_authority"] = "forged"
        write(request_fd, request)
    elif scenario == "duplicate-json-key":
        raw = (b'{"type":"request","type":"start","id":"r1",'
               b'"generation":"' + generation.encode("ascii") +
               b'","action":{"op":"record-denial","args":[]}}')
        os.write(request_fd, struct.pack("!I", len(raw)) + raw)
    elif scenario == "stale-generation":
        request["generation"] = "stale"
        write(request_fd, request)
    elif scenario == "wrong-action":
        request["action"] = {"op": "record-denial", "args": [[]]}
        write(request_fd, request)
    elif scenario == "wrong-pid":
        request["pid"] = os.getpid()
        write(request_fd, request)
    elif scenario == "duplicate-request":
        write(request_fd, request)
        write(request_fd, request)
    else:
        write(request_fd, request)
    if scenario == "broker-crash":
        os._exit(0)
    if scenario == "probe-worker":
        progress = read(response_fd, timeout=8)
        if progress.get("type") != "child-created":
            raise RuntimeError("missing child diagnostic")
        result["worker_rights_probe"] = {
            name: open_process_probe(progress["pid"], mask)
            for name, mask in RIGHTS_TO_PROBE.items()}
        result["worker_duplicate_handle_probe"] = duplicate_handle_probe(
            progress["pid"])
    result.update(read(response_fd, timeout=8))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-handle", type=int, required=True)
    parser.add_argument("--response-handle", type=int, required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--launcher-pid", type=int, required=True)
    args = parser.parse_args()
    req = msvcrt.open_osfhandle(args.request_handle, os.O_WRONLY)
    resp = msvcrt.open_osfhandle(args.response_handle, os.O_RDONLY)
    try:
        print(json.dumps(run(req, resp, args.scenario, args.launcher_pid)), flush=True)
    finally:
        os.close(req); os.close(resp)


if __name__ == "__main__":
    main()
