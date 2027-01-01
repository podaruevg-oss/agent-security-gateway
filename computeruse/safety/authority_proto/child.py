"""Fixed deny-only child. No production backend import or physical API."""

import argparse
import msvcrt
import os
import subprocess
import sys
import time
from .protocol import canonical_action, digest, read, write
from .win32 import (PROCESS_DUP_HANDLE, CREATE_SUSPENDED, DETACHED_PROCESS,
                    INFINITE, kernel, current_handle_inventory,
                    duplicate_handle_probe,
                    open_process_probe, self_creation_identity)


def run(release_handle, report_handle, action_hex, generation, request_id,
        pause_after_release=False, probe_authority_pid=None,
        inventory=False, spawn_descendant=False, crash_evidence=None):
    release_fd = msvcrt.open_osfhandle(release_handle, os.O_RDONLY)
    report_fd = msvcrt.open_osfhandle(report_handle, os.O_WRONLY)
    try:
        action = bytes.fromhex(action_hex)
        if canonical_action(__import__("json").loads(action)) != action:
            return 2
        identity = self_creation_identity()
        if inventory:
            write(report_fd, {"type": "inventory", "pid": os.getpid(),
                              "handles": current_handle_inventory()},
                  max_frame=65536)
        if crash_evidence == "before-release":
            _block_for_crash_evidence()
        message = read(release_fd, timeout=4.0)
        if (type(message) is not dict or set(message) != {
                "type", "pid", "birth", "generation", "request_id", "digest"}
                or message["type"] != "release"
                or type(message["pid"]) is not int or message["pid"] != os.getpid()
                or type(message["birth"]) is not int or message["birth"] != identity
                or type(message["generation"]) is not str
                or message["generation"] != generation
                or message["request_id"] != request_id
                or message["digest"] != digest(action)):
            return 3
        if pause_after_release:
            write(report_fd, {"type": "released", "pid": os.getpid(),
                              "birth": identity, "request_id": request_id})
            time.sleep(5)
        if crash_evidence == "after-release":
            _block_for_crash_evidence()
        # This is a deny-only recording marker. It invokes no OS input API.
        report = {"type": "deny-only-record", "pid": os.getpid(),
                  "birth": identity, "request_id": request_id,
                  "digest": digest(action)}
        if spawn_descendant:
            descendant = subprocess.Popen([sys._base_executable, "-I", "-S",
                "-B", "-c", "import time;time.sleep(5)"], close_fds=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, creationflags=(DETACHED_PROCESS |
                    (CREATE_SUSPENDED if crash_evidence == "descendant-after-report" else 0)))
            report["descendant_pid"] = descendant.pid
        if probe_authority_pid is not None:
            report["authority_open"] = open_process_probe(
                probe_authority_pid, PROCESS_DUP_HANDLE)
            report["authority_duplicate"] = duplicate_handle_probe(
                probe_authority_pid)
        write(report_fd, report)
        if crash_evidence in ("after-report", "descendant-after-report"):
            _block_for_crash_evidence()
        return 0
    except (ValueError, EOFError, TimeoutError, OSError, TypeError):
        return 4
    finally:
        os.close(release_fd)
        os.close(report_fd)


def _block_for_crash_evidence():
    # Test-only: neither pipe EOF nor a timer can let this process self-exit.
    if kernel.WaitForSingleObject(kernel.GetCurrentProcess(), INFINITE) != 0:
        raise RuntimeError("test-only self wait returned")
    raise RuntimeError("test-only self wait unexpectedly signaled")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--release-handle", type=int, required=True)
    parser.add_argument("--report-handle", type=int, required=True)
    parser.add_argument("--action-hex", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--pause-after-release", action="store_true")
    parser.add_argument("--probe-authority-pid", type=int)
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--spawn-descendant", action="store_true")
    parser.add_argument("--test-crash-evidence", choices=("before-release",
        "after-release", "after-report", "descendant-after-report"))
    args = parser.parse_args()
    return run(args.release_handle, args.report_handle, args.action_hex,
               args.generation, args.request_id, args.pause_after_release,
               args.probe_authority_pid, args.inventory,
               args.spawn_descendant, args.test_crash_evidence)


if __name__ == "__main__":
    sys.exit(main())
