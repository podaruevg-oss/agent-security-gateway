"""Independent, one-request, deny-only Authority prototype.

This intentionally has no import of production Gateway, Cerberus or backend.
"""

import argparse
import ctypes
import json
import msvcrt
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from .launch import clean_environment, python_command
from .protocol import canonical_action, digest, read, write
from .settings import load_config
from .win32 import (available, assert_job_member, assert_kill_on_close,
                    close_handle, create_kill_job, kernel,
                    create_suspended_child, creation_identity, handle,
                    restrict_authority_process_access)


def _launch_child(action, generation, request_id, pause_after_release=False,
                  probe_authority=False, spawn_descendant=False,
                  checkpoint=None, crash_evidence=None):
    release_read, release_write = os.pipe()
    report_read, report_write = os.pipe()
    child = None
    job = None
    try:
        job = create_kill_job()
        release_handle, report_handle = handle(release_read), handle(report_write)
        os.set_handle_inheritable(release_handle, True)
        os.set_handle_inheritable(report_handle, True)
        command = python_command("child",
            "--release-handle", str(release_handle),
            "--report-handle", str(report_handle),
            "--action-hex", action.hex(),
            "--generation", generation,
            "--request-id", request_id)
        command = list(command)
        if pause_after_release:
            command.append("--pause-after-release")
        if probe_authority:
            command.extend(("--probe-authority-pid", str(os.getpid())))
            command.append("--inventory")
        if spawn_descendant:
            command.append("--spawn-descendant")
        if crash_evidence in ("before-release", "after-release",
                              "after-report", "descendant-after-report"):
            command.extend(("--test-crash-evidence", crash_evidence))
        if checkpoint is not None:
            checkpoint("before-create", launch_state="not-created")
        child = create_suspended_child(command,
            [release_handle, report_handle],
            str(Path(__file__).resolve().parents[2]),
            clean_environment(), job,
            after_create=(lambda pid, process: checkpoint("after-create", pid,
                process_handle=process, job_handle=job))
            if checkpoint is not None else None)
        os.set_handle_inheritable(release_handle, False)
        os.set_handle_inheritable(report_handle, False)
        os.close(release_read)
        release_read = None
        os.close(report_write)
        report_write = None
        birth = creation_identity(child._handle)
        job_assigned = True
        if checkpoint is not None:
            checkpoint("before-resume", child.pid,
                       process_handle=child._handle, job_handle=job)
        child.resume()
        return (child, release_write, report_read, job, birth, job_assigned,
                release_handle, report_handle)
    except BaseException:
        try:
            if child is not None:
                try:
                    child.kill()
                    child.wait(timeout=3)
                finally:
                    child.close()
        finally:
            close_handle(job)
            for fd in (release_read, release_write, report_read, report_write):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        raise


def serve(request_fd, response_fd, hold=0.0, fault="none",
          crash_point=None, test_event_fd=None, test_gate_fd=None):
    child = None
    release_fd = report_fd = job = None
    prototype_events = 0
    generation = secrets.token_hex(16)
    def checkpoint(point, pid=None, descendant_pid=None, process_handle=None,
                   job_handle=None, launch_state=None):
        if crash_point != point:
            return
        if test_event_fd is None or test_gate_fd is None:
            raise RuntimeError("test crash checkpoint lacks trusted control pipes")
        record = {"point": point, "pid": pid,
                  "descendant_pid": descendant_pid,
                  "launch_state": launch_state or ("created" if pid else "not-created"),
                  "worker_created": process_handle is not None,
                  "worker_birth": None, "worker_live": None,
                  "worker_in_job": None, "job_kill_on_close": None,
                  "descendant_birth": None, "descendant_live": None,
                  "descendant_in_job": None, "worker_handle": None,
                  "descendant_handle": None, "job_handle": None}
        if process_handle is not None:
            if not job_handle or not pid:
                raise RuntimeError("created Worker has no authoritative Job identity")
            assert_job_member(process_handle, job_handle)
            assert_kill_on_close(job_handle)
            record["worker_birth"] = creation_identity(process_handle)
            record["worker_handle"] = int(process_handle)
            record["job_handle"] = int(job_handle)
            record["worker_live"] = kernel.WaitForSingleObject(process_handle, 0) == 0x102
            record["worker_in_job"] = True
            record["job_kill_on_close"] = True
            if not record["worker_live"]:
                raise RuntimeError("Worker died before crash checkpoint")
        descendant_handle = None
        if descendant_pid is not None:
            descendant_handle = kernel.OpenProcess(0x00101000, False, descendant_pid)
            if not descendant_handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                assert_job_member(descendant_handle, job_handle)
                record["descendant_birth"] = creation_identity(descendant_handle)
                record["descendant_handle"] = int(descendant_handle)
                record["descendant_live"] = (
                    kernel.WaitForSingleObject(descendant_handle, 0) == 0x102)
                record["descendant_in_job"] = True
                if not record["descendant_live"]:
                    raise RuntimeError("descendant died before crash checkpoint")
            except BaseException:
                close_handle(descendant_handle)
                raise
        try:
            write(test_event_fd, record)
            if os.read(test_gate_fd, 1) != b"C":
                raise RuntimeError("test checkpoint was not released")
        finally:
            close_handle(descendant_handle)
    load_config(development_harness=True)
    restrict_authority_process_access()
    write(response_fd, {"type": "ready", "generation": generation,
                        "authority_pid": os.getpid()})
    try:
        request = read(request_fd, timeout=5.0)
        if (type(request) is not dict or set(request) != {
                "type", "id", "generation", "action"}
                or request["type"] != "request"
                or type(request["id"]) is not str
                or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", request["id"]) is None
                or request["generation"] != generation):
            raise ValueError("request schema or generation")
        action = canonical_action(request["action"])
        # The record exists only in this process. Nothing serialized back to
        # the broker can become a child release capability.
        record = (request["id"], generation, action, digest(action))
        checkpoint("before-worker", launch_state="not-called")
        (child, release_fd, report_fd, job, birth, job_assigned,
         child_release_handle, child_report_handle) = _launch_child(
            action, generation, request["id"],
            fault == "worker-crash-after-release", fault == "probe-worker",
            fault == "descendant-test" or crash_point == "descendant-after-report",
            checkpoint, crash_point)
        print(f"CHILD_PID={child.pid};JOB_ASSIGNED={job_assigned}",
              file=sys.stderr, flush=True)
        if fault == "probe-worker":
            inventory = read(report_fd, timeout=4.0, peer=child,
                             max_frame=65536)
            if (inventory.get("type") != "inventory"
                    or inventory.get("pid") != child.pid
                    or type(inventory.get("handles")) is not list):
                raise ValueError("child handle inventory missing")
            inherited_records = [entry for entry in inventory["handles"]
                                 if entry["inheritable"]]
            print("HANDLE_COUNT=" + str(len(inventory["handles"])),
                  file=sys.stderr, flush=True)
            print("HANDLE_INHERITABLE=" + json.dumps(inherited_records,
                  separators=(",", ":")), file=sys.stderr, flush=True)
            expected = {child_release_handle, child_report_handle}
            inherited = {entry["handle"] for entry in inventory["handles"]
                         if entry["inheritable"]}
            inherited_records_by_handle = {
                entry["handle"]: entry for entry in inherited_records}
            if (inherited != expected
                    or any(inherited_records_by_handle[value].get("file_type") != 3
                           for value in expected)):
                raise ValueError("unexpected inheritable child handle")
            print("INHERIT_EXPECTED=" + repr(sorted(expected)) +
                  ";INHERIT_OBSERVED=" + repr(sorted(inherited)),
                  file=sys.stderr, flush=True)
            print("INHERIT_RELEASE=" + json.dumps(
                inherited_records_by_handle[child_release_handle],
                separators=(",", ":")), file=sys.stderr, flush=True)
            print("INHERIT_REPORT=" + json.dumps(
                inherited_records_by_handle[child_report_handle],
                separators=(",", ":")), file=sys.stderr, flush=True)
            write(response_fd, {"type": "child-created", "pid": child.pid})
        if hold:
            time.sleep(hold)  # trusted test launcher option, not request data
        checkpoint("before-release", child.pid,
                   process_handle=child._handle, job_handle=job)
        if available(request_fd) < 0:
            raise EOFError("broker disconnected before release")
        if fault == "worker-crash-before-release":
            child.kill(); child.wait(timeout=3)
        if child.poll() is not None:
            raise RuntimeError("child exited before release")
        # One-use local decision. No broker message can write release_fd.
        release = {"type": "release", "pid": child.pid,
                   "birth": birth, "generation": record[1],
                   "request_id": record[0], "digest": record[3]}
        if fault == "malformed-release":
            release = {"type": "release", "token": "forged"}
        elif fault == "wrong-child-pid":
            release["pid"] += 1
        elif fault == "wrong-birth":
            release["birth"] += 1
        elif fault == "wrong-digest":
            release["digest"] = "0" * 64
        elif fault == "wrong-generation":
            release["generation"] = "stale"
        write(release_fd, release)
        checkpoint("after-release", child.pid,
                   process_handle=child._handle, job_handle=job)
        if fault == "duplicate-release":
            # The first frame may be consumed as soon as it is written. A
            # replay attempt can race EOF and is harmless either way.
            try:
                write(release_fd, release)
            except BrokenPipeError:
                pass
        os.close(release_fd)
        release_fd = None
        event = read(report_fd, timeout=4.0, peer=child)
        checkpoint("after-report", child.pid,
                   process_handle=child._handle, job_handle=job)
        checkpoint("descendant-after-report", child.pid,
                   event.get("descendant_pid") if type(event) is dict else None,
                   process_handle=child._handle, job_handle=job)
        if fault == "worker-crash-after-release":
            if event.get("type") != "released":
                raise ValueError("worker did not acknowledge release")
            child.kill(); child.wait(timeout=3)
            raise RuntimeError("worker died after release before operation")
        expected_event = {"type": "deny-only-record", "pid": child.pid,
                          "birth": birth, "request_id": record[0],
                          "digest": record[3]}
        descendant_pid = None
        if fault == "descendant-test":
            descendant_pid = event.get("descendant_pid")
            if type(descendant_pid) is not int or descendant_pid <= 0:
                raise ValueError("descendant diagnostic missing")
            expected_event["descendant_pid"] = descendant_pid
        if fault == "probe-worker":
            if (event.get("authority_open") != {
                    "mask": 64, "granted": False, "error": 5}
                    or event.get("authority_duplicate") != {
                        "granted": False, "stage": "OpenProcessQuery", "error": 5}):
                raise ValueError("worker could open Authority handles")
            expected_event["authority_open"] = event["authority_open"]
            expected_event["authority_duplicate"] = event["authority_duplicate"]
        if event != expected_event:
            raise ValueError("wrong child report")
        if child.wait(timeout=3) != 0:
            raise RuntimeError("child failure")
        prototype_events = 1
        write(response_fd, {"type": "result", "status": "DENY_ONLY_RECORDED",
                            "prototype_events": 1,
                            "protected_backend_calls": 0,
                            "job_assigned": job_assigned,
                            "worker_to_authority_probe": (
                                {"open": event["authority_open"],
                                 "duplicate": event["authority_duplicate"]}
                                if fault == "probe-worker" else None),
                            "child_pid": child.pid, "child_birth": birth,
                            "descendant_pid": descendant_pid})
    except (EOFError, TimeoutError, ValueError, RuntimeError, OSError,
            subprocess.TimeoutExpired) as exc:
        try:
            write(response_fd, {"type": "result", "status": "DENIED",
                                "reason": type(exc).__name__ + ":" + str(exc)
                                + ":child=" + str(child.poll() if child else None),
                                "prototype_events": 0,
                                "protected_backend_calls": 0})
        except OSError:
            pass
    finally:
        print(f"EVENT_COUNT={prototype_events}", file=sys.stderr, flush=True)
        if release_fd is not None:
            os.close(release_fd)
        if report_fd is not None:
            os.close(report_fd)
        try:
            if child is not None:
                try:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=3)
                finally:
                    child.close()
        finally:
            close_handle(job)
            os.close(request_fd)
            os.close(response_fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-handle", type=int, required=True)
    parser.add_argument("--response-handle", type=int, required=True)
    parser.add_argument("--hold-before-release", type=float, default=0.0)
    parser.add_argument("--fault", default="none", choices=(
        "none", "malformed-release", "wrong-child-pid", "wrong-birth",
        "wrong-digest", "wrong-generation", "duplicate-release",
        "worker-crash-before-release", "worker-crash-after-release",
        "probe-worker", "descendant-test"))
    parser.add_argument("--test-crash-point", choices=(
        "before-worker", "before-create", "after-create", "before-resume",
        "before-release", "after-release", "after-report",
        "descendant-after-report"))
    parser.add_argument("--test-event-handle", type=int)
    parser.add_argument("--test-gate-handle", type=int)
    args = parser.parse_args()
    req = msvcrt.open_osfhandle(args.request_handle, os.O_RDONLY)
    resp = msvcrt.open_osfhandle(args.response_handle, os.O_WRONLY)
    event = (msvcrt.open_osfhandle(args.test_event_handle, os.O_WRONLY)
             if args.test_event_handle is not None else None)
    gate = (msvcrt.open_osfhandle(args.test_gate_handle, os.O_RDONLY)
            if args.test_gate_handle is not None else None)
    try:
        serve(req, resp, args.hold_before_release, args.fault,
              args.test_crash_point, event, gate)
    finally:
        for fd in (event, gate):
            if fd is not None:
                os.close(fd)


if __name__ == "__main__":
    main()
