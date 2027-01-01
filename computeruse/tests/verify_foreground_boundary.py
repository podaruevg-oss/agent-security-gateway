"""G07 headless foreground/batch oracle; never reads the real desktop."""

from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = {
    "safety/action_content.py": "d4ff976c2dcd17f7591fa41ec0a23dbcc4c615dd22344163073234f9d1aa514d",
    "safety/gateway.py": "a7d336e5b5f5a2197b115ee1f4df93a7b0be68b5ef95789f1457b450c69b111d",
    "safety/action_worker.py": "badc4d07b7ad8d8825948abdb221be69df638937efe414932983fa48989b7736",
    "tests/worker_fixtures.py": "20faf3819d61d4d7436b6653eba208106a9629f1c4dd52275c16dbd6f3d85e8d",
    "safety/supervisor.py": "3aac5d3954977ef25a23ecd4b0250bc3b81ff50cb8f90d0d3fff655f775e45bc",
    "safety/__init__.py": "ad1fe5302b58abeed97db9421933c033b09d3948e4b0c7039892e0754381bfa5",
}


def verify_sources(expected=None):
    for name, digest in (EXPECTED if expected is None else expected).items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise AssertionError(f"source hash mismatch: {name}")


def expect_fail(fn):
    try:
        fn()
    except (AssertionError, AttributeError):
        return
    raise AssertionError("negative control did not fail")


def main():
    verify_sources()
    forged = dict(EXPECTED)
    forged["safety/gateway.py"] = "0" * 64
    expect_fail(lambda: verify_sources(forged))

    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    from worker_fixtures import RecordingBackend
    from safety.action_worker import ActionWorker
    from safety.gateway import (AUTHORIZED, DENIED, EXECUTED, FOREGROUND_CHANGED,
                                REOBSERVE_REQUIRED, STALE_OBSERVATION,
                                ActionRequest, ForegroundIdentity, InputGateway)
    from safety.supervisor import Cerberus, State

    class Clock:
        now = 100.0

        def __call__(self):
            return self.now

    class Window:
        def __init__(self):
            self.value = ForegroundIdentity(101, 201, 301, 1)

        def snapshot(self):
            return self.value

        def change(self, window_id):
            self.value = ForegroundIdentity(window_id, 201, 301,
                                             self.value.revision + 1)

    clock, window, backend = Clock(), Window(), RecordingBackend()
    core = Cerberus(clock=clock, lease_ttl=0.1)
    gateway = InputGateway(core, backend, clock, max_age=1, foreground=window)
    gateway.runtime_started("runtime")
    core.emergency_channel_heartbeat()
    assert core.arm_local() and core.state is State.ARMED

    def plan(observation, name):
        outcome, request = gateway.build_request(
            "runtime", observation.runtime_generation, observation.observation_id,
            ActionRequest(name, "synthetic"))
        assert outcome is AUTHORIZED and request is not None
        return request

    first = gateway.observe("runtime")
    assert first.foreground == window.snapshot()
    assert gateway.submit("runtime", plan(first, "same")) is EXECUTED
    assert backend.calls == 1

    second = gateway.observe("runtime")
    changed = plan(second, "changed")
    remaining = plan(second, "remaining")
    pending_before = dict(core._pending)
    state_before, epoch_before = core.state, core._epoch
    window.change(102)
    assert gateway.submit("runtime", changed) is FOREGROUND_CHANGED
    assert backend.calls == 1 and core._pending == pending_before
    assert core.state is state_before and core._epoch == epoch_before
    window.change(101)  # A -> B -> A cannot resume the old batch.
    assert gateway.submit("runtime", remaining) is REOBSERVE_REQUIRED
    assert gateway.build_request("runtime", second.runtime_generation,
                                 second.observation_id,
                                 ActionRequest("later", "synthetic")) == (REOBSERVE_REQUIRED, None)
    assert backend.calls == 1 and core._pending == pending_before

    third = gateway.observe("runtime")
    assert third.foreground.revision > first.foreground.revision
    assert gateway.submit("runtime", plan(third, "new-observation")) is EXECUTED
    assert backend.calls == 2

    batch = gateway.observe("runtime")
    one, two, three = (plan(batch, name) for name in ("one", "two", "three"))
    assert gateway.submit("runtime", one) is EXECUTED
    assert backend.calls == 3
    window.change(103)
    assert gateway.submit("runtime", two) is FOREGROUND_CHANGED
    assert gateway.submit("runtime", three) is REOBSERVE_REQUIRED
    assert backend.calls == 3

    # G06 freshness wins over a foreground mismatch; it does not abort the
    # newer observation's batch or touch Cerberus pending leases.
    current = gateway.observe("runtime")
    current_request = plan(current, "current")
    pending_before = dict(core._pending)
    assert gateway.submit("runtime", three) is STALE_OBSERVATION
    assert core._pending == pending_before
    assert gateway.submit("runtime", current_request) is EXECUTED
    assert backend.calls == 4

    old = plan(current, "pre-restart")
    old_generation = current.runtime_generation
    gateway.runtime_started("runtime")
    assert gateway.generation == old_generation + 1
    assert core.state is State.DISARMED
    assert gateway.submit("runtime", old) is STALE_OBSERVATION
    assert backend.calls == 4

    # No foreground source is the production default and must deny observation.
    no_window = InputGateway(Cerberus(clock=clock), RecordingBackend(), clock)
    no_window.runtime_started("other")
    assert no_window.observe("other") is None
    assert no_window.submit("other", ActionRequest("legacy", "synthetic")) is STALE_OBSERVATION
    assert not hasattr(gateway, "perform")
    expect_fail(lambda: gateway.perform(ActionRequest("bypass", "synthetic")))
    assert not bool(FOREGROUND_CHANGED) and not bool(REOBSERVE_REQUIRED)
    assert not bool(DENIED)

    # UI captured under A cannot receive B's foreground identity at ingestion.
    class CaptureSource:
        def capture(self):
            return {"window_id": 101, "foreground": "forged-B"}

    capture_window, capture_backend = Window(), RecordingBackend()
    capture_core = Cerberus(clock=clock, heartbeat_timeout=1000,
                            emergency_timeout=1000, lease_ttl=100)
    capture_gateway = InputGateway(
        capture_core, capture_backend, clock, max_age=10,
        foreground=capture_window, capture_source=CaptureSource())
    capture_gateway.runtime_started("capture-runtime")
    capture_core.emergency_channel_heartbeat()
    assert capture_core.arm_local()
    captured_a = capture_gateway.capture_ui("capture-runtime")
    assert captured_a is not None
    capture_window.change(102)
    assert capture_gateway.observe("capture-runtime", capture=captured_a) is None
    assert capture_backend.calls == 0 and capture_gateway.worker_history == ()
    assert capture_gateway.observe("capture-runtime", capture=captured_a) is None
    stale_version = capture_gateway.capture_ui("capture-runtime")
    identity_b = capture_window.snapshot()
    capture_gateway._record_foreground(
        ForegroundIdentity(999, identity_b.process_id,
                           identity_b.process_birth, identity_b.revision + 1))
    capture_gateway._record_foreground(identity_b)
    assert capture_gateway.observe("capture-runtime", capture=stale_version) is None
    captured_b = capture_gateway.capture_ui("capture-runtime")
    current = capture_gateway.observe("capture-runtime", capture=captured_b)
    assert current.observation.foreground == capture_window.snapshot()
    assert current.payload["foreground"] == "forged-B"  # Still UI data.
    outcome, bound = capture_gateway.build_request(
        "capture-runtime", current.observation.runtime_generation,
        current.observation.observation_id, ActionRequest("bound", "synthetic"))
    assert outcome is AUTHORIZED
    assert capture_gateway.submit("capture-runtime", bound) is EXECUTED
    assert capture_backend.calls == 1

    # A trusted A-B-A control update invalidates a pending START even if the
    # returned identity has the same fields as the captured foreground.
    current_observation = capture_gateway._current
    identity = current_observation.foreground
    outcome, changed_at_start = capture_gateway.build_request(
        "capture-runtime", current_observation.runtime_generation,
        current_observation.observation_id, ActionRequest("aba", "synthetic"))
    assert outcome is AUTHORIZED and changed_at_start is not None
    original_hook = ActionWorker._before_atomic_start
    def change_after_delivery(self):
        capture_gateway._record_foreground(
            ForegroundIdentity(103, identity.process_id, identity.process_birth,
                               identity.revision + 1))
        capture_gateway._record_foreground(identity)
        assert capture_gateway._foreground_version > current_observation.control_version
    ActionWorker._before_atomic_start = change_after_delivery
    try:
        start_outcome = capture_gateway.submit("capture-runtime", changed_at_start)
        assert start_outcome is REOBSERVE_REQUIRED, start_outcome
    finally:
        ActionWorker._before_atomic_start = original_hook
    assert capture_backend.calls == 1
    assert capture_gateway.worker_history[-1].reaped

    print("G07_FOREGROUND_BOUNDARY_OK")


if __name__ == "__main__":
    main()
