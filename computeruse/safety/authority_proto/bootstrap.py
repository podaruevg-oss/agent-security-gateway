"""Trusted test launcher: keeps Authority process HANDLE out of broker."""

import argparse
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
import time
from .launch import clean_environment, python_command
from .protocol import read
from .win32 import (handle, process_alive, kernel, creation_identity,
                    assert_job_member, assert_kill_on_close,
                    restrict_authority_process_access)


WAIT_TIMEOUT = 0x102
SYNCHRONIZE_AND_QUERY = 0x00101000


def _retain_live_target(authority_handle, source_handle, pid, birth):
    if (type(pid) is not int or pid <= 0 or type(birth) is not int or birth <= 0
            or type(source_handle) is not int or source_handle <= 0):
        raise RuntimeError("created crash target lacks retained handle identity")
    exact = _duplicate_handle(authority_handle, source_handle)
    try:
        if kernel.GetProcessId(exact) != pid or creation_identity(exact) != birth:
            raise RuntimeError("crash target creation identity changed")
        _require_live(exact)
        return exact
    except BaseException:
        kernel.CloseHandle(exact)
        raise


def _duplicate_handle(authority_handle, source_handle):
    if type(source_handle) is not int or source_handle <= 0:
        raise RuntimeError("missing Authority-owned handle")
    exact = wintypes.HANDLE()
    if not kernel.DuplicateHandle(authority_handle, source_handle,
            kernel.GetCurrentProcess(), ctypes.byref(exact), 0, False, 0x2):
        raise ctypes.WinError(ctypes.get_last_error())
    return exact.value


def _require_live(exact):
    if kernel.WaitForSingleObject(exact, 0) != WAIT_TIMEOUT:
        raise RuntimeError("crash target already terminated before Authority kill")


def _validate_checkpoint(record, point):
    if type(record) is not dict or record.get("point") != point:
        raise RuntimeError("wrong synchronized crash checkpoint")
    absent = point in ("before-worker", "before-create")
    if absent:
        expected = "not-called" if point == "before-worker" else "not-created"
        if (record.get("launch_state") != expected or
                record.get("worker_created") is not False or
                record.get("pid") is not None):
            raise RuntimeError("pre-create checkpoint does not prove no creation")
    elif (record.get("launch_state") != "created" or
          record.get("worker_created") is not True or
          record.get("worker_live") is not True or
          record.get("worker_in_job") is not True or
          record.get("job_kill_on_close") is not True or
          any(type(record.get(key)) is not int or record[key] <= 0 for key in
              ("pid", "worker_birth", "worker_handle", "job_handle"))):
        raise RuntimeError("created Worker lacks live Job evidence")
    descendant = point == "descendant-after-report"
    if descendant and (record.get("descendant_live") is not True or
                       record.get("descendant_in_job") is not True or
                       any(type(record.get(key)) is not int or record[key] <= 0
                           for key in ("descendant_pid", "descendant_birth",
                                       "descendant_handle"))):
        raise RuntimeError("descendant lacks live Job evidence")
    if not descendant and record.get("descendant_pid") is not None:
        raise RuntimeError("unexpected descendant at crash checkpoint")
    return not absent


def _control_process():
    # Test-only negative control: self-wait cannot expire or react to pipe EOF.
    return subprocess.Popen([sys._base_executable, "-I", "-S", "-B", "-c",
        "import ctypes; k=ctypes.WinDLL('kernel32'); "
        "k.GetCurrentProcess.restype=ctypes.c_void_p; "
        "k.WaitForSingleObject.argtypes=[ctypes.c_void_p,ctypes.c_uint32]; "
        "k.WaitForSingleObject(k.GetCurrentProcess(),0xffffffff)"],
        close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, creationflags=0x00000008)


def _spawn(module, inherited, arguments, capture=False):
    for fd in inherited:
        os.set_handle_inheritable(handle(fd), True)
    startup = subprocess.STARTUPINFO()
    startup.lpAttributeList = {"handle_list": [handle(fd) for fd in inherited]}
    try:
        return subprocess.Popen(python_command(module.rsplit(".", 1)[-1],
                                               *arguments),
            close_fds=True, startupinfo=startup,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE, env=clean_environment())
    finally:
        for fd in inherited:
            os.set_handle_inheritable(handle(fd), False)


def run(scenario, hold=0.0, fault="none", crash_point=None,
        negative_control=False):
    # This trusted launcher retains the Authority process HANDLE. Deny the
    # untrusted broker access to the launcher's handle table before spawning it.
    restrict_authority_process_access()
    req_read, req_write = os.pipe()
    resp_read, resp_write = os.pipe()
    if scenario == "authority-crash":
        crash_point = crash_point or "before-release"
    event_read = event_write = gate_read = gate_write = None
    if crash_point is not None:
        event_read, event_write = os.pipe()
        gate_read, gate_write = os.pipe()
    authority = broker = control = None
    attacker_result = None
    observed_crash = None
    watched = []
    pre_kill = None
    post_kill = None
    control_evidence = None
    try:
        if negative_control:
            if crash_point is None:
                raise ValueError("negative control requires a crash checkpoint")
            control = _control_process()
        authority_inherited = [req_read, resp_write]
        authority_args = ["--request-handle", str(handle(req_read)),
            "--response-handle", str(handle(resp_write)),
            "--hold-before-release", str(hold), "--fault", fault]
        if crash_point is not None:
            authority_inherited.extend((event_write, gate_read))
            authority_args.extend(("--test-crash-point", crash_point,
                "--test-event-handle", str(handle(event_write)),
                "--test-gate-handle", str(handle(gate_read))))
        authority = _spawn("safety.authority_proto.authority",
            authority_inherited, authority_args)
        os.close(req_read); req_read = None
        os.close(resp_write); resp_write = None
        if crash_point is not None:
            os.close(event_write); event_write = None
            os.close(gate_read); gate_read = None
        broker_request_handle = handle(req_write)
        broker = _spawn("safety.authority_proto.broker", [req_write, resp_read],
            ["--request-handle", str(handle(req_write)),
             "--response-handle", str(handle(resp_read)),
             "--launcher-pid", str(os.getpid()),
             "--scenario", scenario], capture=True)
        os.close(req_write); req_write = None
        os.close(resp_read); resp_read = None
        if scenario == "hold-request":
            time.sleep(0.15)
            attacker = subprocess.run(python_command("attacker",
                "--broker-pid", str(broker.pid), "--request-handle",
                str(broker_request_handle)), capture_output=True, timeout=4,
                env=clean_environment())
            attacker_result = json.loads(attacker.stdout)
        if crash_point is not None:
            try:
                observed_crash = read(event_read, timeout=8.0, peer=authority)
            except EOFError as exc:
                diagnostic = authority.communicate(timeout=3)[1]
                broker_diagnostic = broker.communicate(timeout=3)[0]
                raise RuntimeError(f"Authority died before checkpoint: {diagnostic!r}; "
                                   f"broker={broker_diagnostic!r}") from exc
            created = _validate_checkpoint(observed_crash, crash_point)
            if created:
                watched.append(_retain_live_target(authority._handle,
                    observed_crash["worker_handle"], observed_crash["pid"],
                    observed_crash["worker_birth"]))
            if crash_point == "descendant-after-report":
                watched.append(_retain_live_target(authority._handle,
                    observed_crash["descendant_handle"], observed_crash["descendant_pid"],
                    observed_crash["descendant_birth"]))
            if authority.poll() is not None:
                raise RuntimeError("Authority died before pre-kill evidence")
            for exact in watched:
                _require_live(exact)
            if created:
                expected_job = _duplicate_handle(authority._handle,
                                                 observed_crash["job_handle"])
                try:
                    assert_kill_on_close(expected_job)
                    for exact in watched:
                        assert_job_member(exact, expected_job)
                    if control is not None:
                        member = wintypes.BOOL()
                        if not kernel.IsProcessInJob(control._handle, expected_job,
                                                     ctypes.byref(member)) or member.value:
                            raise RuntimeError("negative control Job exclusion unproven")
                finally:
                    kernel.CloseHandle(expected_job)
            if control is not None:
                _require_live(control._handle)
            # Final liveness observation follows Job-handle closure and is
            # immediately adjacent to the Authority termination boundary.
            if authority.poll() is not None:
                raise RuntimeError("Authority exited before synchronized kill")
            for exact in watched:
                _require_live(exact)
            pre_kill = {"authority_alive": True,
                        "target_count": len(watched),
                        "targets_live": True,
                        "control_outside_job": True if control is not None else None,
                        "job_membership": not created or all(
                            observed_crash[key] is True for key in (
                                ("worker_in_job", "job_kill_on_close") +
                                (("descendant_in_job",) if len(watched) == 2 else ())))}
            if not pre_kill["job_membership"]:
                raise RuntimeError("pre-kill Job evidence incomplete")
            # PRE_KILL_EVIDENCE_COMPLETE -> AUTHORITY_TERMINATED.
            authority.kill()
            authority.wait(timeout=3)
            post_kill = []
            for exact in watched:
                if kernel.WaitForSingleObject(exact, 5000) != 0:
                    raise RuntimeError("Job did not terminate a crash target")
                exit_code = wintypes.DWORD()
                if not kernel.GetExitCodeProcess(exact, ctypes.byref(exit_code)):
                    raise ctypes.WinError(ctypes.get_last_error())
                post_kill.append(exit_code.value)
            if control is not None:
                _require_live(control._handle)
                control_evidence = {"alive_before": True,
                                    "alive_after": True, "cleaned": False}
                control.kill()
                control.wait(timeout=3)
                control_evidence["cleaned"] = control.poll() is not None
            os.close(gate_write); gate_write = None
        broker_out, broker_err = broker.communicate(timeout=12)
        auth_err = authority.communicate(timeout=6)[1]
        if authority.returncode not in (0, -9) and scenario != "authority-crash":
            raise RuntimeError(f"authority exit {authority.returncode}: {auth_err!r}")
        if broker.returncode != 0 and scenario not in (
                "authority-crash", "hold-request"):
            raise RuntimeError(f"broker exit {broker.returncode}: {broker_err!r}; "
                               f"authority={auth_err!r}")
        error_text = auth_err.decode(errors="replace")
        child_pid = None
        authority_events = None
        for line in error_text.splitlines():
            if line.startswith("CHILD_PID="):
                child_pid = int(line.split(";", 1)[0].split("=", 1)[1])
            if line.startswith("EVENT_COUNT="):
                authority_events = int(line.split("=", 1)[1])
        return {"broker": json.loads(broker_out) if broker_out.strip() else None,
                "same_account_attacker": attacker_result,
                "broker_exit": broker.returncode,
                "authority_exit": authority.returncode,
                "authority_stderr": error_text,
                "crash_checkpoint": observed_crash,
                "pre_kill": pre_kill,
                "post_kill_exit_codes": post_kill,
                "negative_control": control_evidence,
                "crash_targets_exited": all(
                    kernel.WaitForSingleObject(exact, 0) == 0 for exact in watched),
                "trusted_child_pid": child_pid,
                "trusted_authority_events": authority_events,
                "child_alive_after_authority_exit": (
                    process_alive(child_pid) if child_pid is not None else None),
                "descendant_alive_after_authority_exit": (
                    process_alive(json.loads(broker_out)["descendant_pid"])
                    if broker_out.strip() and json.loads(broker_out).get(
                        "descendant_pid") else None)}
    finally:
        for exact in watched:
            kernel.CloseHandle(exact)
        for fd in (req_read, req_write, resp_read, resp_write,
                   event_read, event_write, gate_read, gate_write):
            if fd is not None:
                try: os.close(fd)
                except OSError: pass
        for process in (broker, authority):
            if process is not None and process.poll() is None:
                process.kill(); process.wait(timeout=3)
            if process is not None:
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
        if control is not None and control.poll() is None:
            control.kill(); control.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario")
    parser.add_argument("--hold", type=float, default=0.0)
    parser.add_argument("--fault", default="none")
    args = parser.parse_args()
    print(json.dumps(run(args.scenario, args.hold, args.fault)))


if __name__ == "__main__":
    main()
