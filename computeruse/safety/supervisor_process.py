"""Standalone Cerberus broker; owns the separate emergency listener process.

The physical input backend remains deny-only. Headless modes never start hooks.
"""

import json
from multiprocessing import Event, Pipe, Process
import sys
import time

from safety.gateway import InputGateway
from safety.supervisor import Cerberus


def create_supervisor() -> tuple[Cerberus, InputGateway]:
    core = Cerberus()  # Always DISARMED, with a fresh epoch after restart.
    return core, InputGateway(core)  # DenyBackend until physical adapter review.


def apply_listener_message(core: Cerberus, message, expected_pid: int) -> bool:
    """Validate the private Pipe message and update Cerberus in one place."""
    if (not isinstance(message, tuple) or len(message) != 2
            or message[1] != expected_pid or type(message[0]) is not str):
        core.emergency_channel_failed()
        return False
    if message[0] == "heartbeat":
        core.emergency_channel_heartbeat()
        return True
    if message[0] == "emergency_stop":
        core.emergency_stop()
        return True
    core.emergency_channel_failed()
    return False


def supervise_listener_once(core: Cerberus, connection, listener_alive: bool,
                            expected_pid: int) -> bool:
    if not listener_alive:
        core.emergency_channel_failed()
        return False
    try:
        while connection.poll():
            if not apply_listener_message(core, connection.recv(), expected_pid):
                return False
    except (EOFError, OSError):
        core.emergency_channel_failed()
        return False
    core.watchdog()
    return True


def run_live(manual_test: bool = False) -> int:
    """Only live/manual entrypoints start the Windows hook child process."""
    from safety.emergency_listener import run_listener

    core, _gateway = create_supervisor()
    receive, send = Pipe(duplex=False)
    shutdown = Event()
    listener = Process(target=run_listener, args=(send, shutdown),
                       name="Cerberus Emergency Listener")
    listener.start()
    send.close()
    print("CERBERUS STATE: DISARMED; waiting for physical F12", flush=True)
    deadline = time.monotonic() + 60 if manual_test else None
    try:
        while deadline is None or time.monotonic() < deadline:
            if not supervise_listener_once(core, receive, listener.is_alive(), listener.pid):
                print("CERBERUS STATE: DISARMED; listener unavailable", flush=True)
                return 1
            if core.state.value == "EMERGENCY_STOP":
                print("CERBERUS STATE: EMERGENCY_STOP; F12 observed", flush=True)
                return 0 if manual_test else _continue_after_stop(core, receive, listener)
            time.sleep(0.02)
        print("MANUAL F12 TEST: TIMEOUT; no F12 observed", flush=True)
        return 1
    finally:
        shutdown.set()
        listener.join(timeout=0.5)
        if listener.is_alive():
            listener.terminate()
            listener.join(timeout=1)
        receive.close()


def _continue_after_stop(core: Cerberus, connection, listener) -> int:
    while True:
        if not supervise_listener_once(core, connection, listener.is_alive(), listener.pid):
            return 1
        time.sleep(0.02)


def serve_stdio() -> int:
    """Request-only IPC. No arm, heartbeat or backend-selection command exists."""
    core, gateway = create_supervisor()
    from safety.gateway import ActionRequest

    while True:
        line = sys.stdin.buffer.readline(4097)
        if not line:
            return 0
        if len(line) > 4096 or not line.endswith(b"\n"):
            return 2  # Malformed framing closes the channel, never permits input.
        allowed = False
        try:
            message = json.loads(line)
            if (type(message) is dict and message.get("type") == "action"
                    and type(message.get("runtime_id")) is str
                    and type(message.get("action_id")) is str
                    and type(message.get("kind")) is str
                    and len(message) == 4):
                action = ActionRequest(message["action_id"], message["kind"])
                # Legacy action-only IPC is deliberately rejected by submit.
                allowed = bool(gateway.submit(message["runtime_id"], action))
        except (ValueError, TypeError):
            pass
        core.watchdog()
        sys.stdout.write(json.dumps({"allow": allowed is True}) + "\n")
        sys.stdout.flush()


def main() -> int:
    core, _gateway = create_supervisor()
    if sys.argv[1:] == ["--headless-state"]:
        print(core.state.value)
        return 0
    if sys.argv[1:] == ["--stdio"]:
        return serve_stdio()
    if sys.argv[1:] == ["--manual-f12"]:
        return run_live(manual_test=True)
    if sys.argv[1:]:
        return 2
    return run_live()


if __name__ == "__main__":
    raise SystemExit(main())
