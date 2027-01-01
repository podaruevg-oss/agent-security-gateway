"""Headless G06 oracle: synthetic observations and recording backend only."""

from dataclasses import replace
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = {
    "safety/action_content.py": "d4ff976c2dcd17f7591fa41ec0a23dbcc4c615dd22344163073234f9d1aa514d",
    "safety/gateway.py": "a7d336e5b5f5a2197b115ee1f4df93a7b0be68b5ef95789f1457b450c69b111d",
    "safety/action_worker.py": "badc4d07b7ad8d8825948abdb221be69df638937efe414932983fa48989b7736",
    "tests/worker_fixtures.py": "20faf3819d61d4d7436b6653eba208106a9629f1c4dd52275c16dbd6f3d85e8d",
    "safety/observation_gateway.py": "420c751617f8e9b34f01d464c133a699a7ec2af449d3c2c885a32feb04c2c108",
    "safety/supervisor.py": "3aac5d3954977ef25a23ecd4b0250bc3b81ff50cb8f90d0d3fff655f775e45bc",
    "safety/__init__.py": "ad1fe5302b58abeed97db9421933c033b09d3948e4b0c7039892e0754381bfa5",
}


def verify_sources(expected=None):
    for name, digest in (EXPECTED if expected is None else expected).items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name


def must_fail(fn):
    try:
        fn()
    except (AssertionError, AttributeError):
        return
    raise AssertionError("negative control did not fail")


def main():
    verify_sources()
    forged = dict(EXPECTED)
    forged["safety/gateway.py"] = "0" * 64
    must_fail(lambda: verify_sources(forged))

    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    from worker_fixtures import RecordingBackend
    from safety.action_worker import ActionWorker
    from safety.supervisor import StartTicket
    from safety.gateway import (AUTHORIZED, DENIED, EXECUTED, STALE_OBSERVATION,
                                ActionRequest, ForegroundIdentity, InputGateway)
    from safety.observation_gateway import ObservationGateway
    from safety.supervisor import Cerberus, State

    assert ObservationGateway is InputGateway  # one class and dispatch method

    class Clock:
        now = 100.0

        def __call__(self):
            return self.now

    class StableForeground:
        def snapshot(self):
            return ForegroundIdentity(101, 201, 301, 1)

    clock, backend = Clock(), RecordingBackend()
    core = Cerberus(clock=clock, heartbeat_timeout=2, emergency_timeout=0.5,
                    lease_ttl=0.1)
    gateway = InputGateway(core, backend, clock, max_age=1,
                           foreground=StableForeground())
    action = ActionRequest("a1", "synthetic")
    gateway.runtime_started("runtime-1")
    core.emergency_channel_heartbeat()
    assert core.arm_local()
    first = gateway.observe("runtime-1")
    assert first is not None and first.runtime_generation == gateway.generation
    outcome, request = gateway.build_request(
        "runtime-1", first.runtime_generation, first.observation_id, action)
    assert outcome is AUTHORIZED and request is not None
    assert request.lease is not None and request.policy_category == "synthetic"
    assert gateway.submit("runtime-1", request) is EXECUTED
    assert gateway.submit("runtime-1", request) is DENIED  # one-use lease
    assert backend.calls == 1
    backend.reset()

    # Old action-only API and public direct-backend attempt cannot execute.
    old_state, old_epoch = core.state, core._epoch
    assert gateway.submit("runtime-1", action) is STALE_OBSERVATION
    assert not bool(gateway.submit("runtime-1", action))
    assert not hasattr(gateway, "backend") and not hasattr(gateway, "perform")
    must_fail(lambda: gateway.perform(action))
    assert core.state is old_state and core._epoch == old_epoch
    assert backend.calls == 0

    outcome, old_request = gateway.build_request(
        "runtime-1", first.runtime_generation, first.observation_id, action)
    assert outcome is AUTHORIZED
    pending_before = dict(core._pending)
    state_before, epoch_before = core.state, core._epoch
    second = gateway.observe("runtime-1")
    assert second.sequence == first.sequence + 1
    assert gateway.submit("runtime-1", old_request) is STALE_OBSERVATION
    assert gateway.submit("runtime-1", old_request) is STALE_OBSERVATION
    assert gateway.build_request("runtime-1", first.runtime_generation,
                                 first.observation_id, action) == (STALE_OBSERVATION, None)
    assert core._pending == pending_before
    assert core.state is state_before and core._epoch == epoch_before
    assert backend.calls == 0

    unknown = replace(old_request, observation_id="unknown")
    assert gateway.submit("runtime-1", unknown) is STALE_OBSERVATION
    assert core._pending == pending_before and backend.calls == 0

    outcome, current = gateway.build_request(
        "runtime-1", second.runtime_generation, second.observation_id, action)
    assert outcome is AUTHORIZED
    forged_action = replace(current, action=ActionRequest("a1", "synthetic", ("changed",)))
    assert gateway.submit("runtime-1", forged_action) is DENIED
    assert backend.calls == 0
    outcome, current = gateway.build_request(
        "runtime-1", second.runtime_generation, second.observation_id, action)
    assert outcome is AUTHORIZED
    assert gateway.submit("runtime-1", current) is EXECUTED
    assert backend.calls == 1
    backend.reset()

    outcome, policy_request = gateway.build_request(
        "runtime-1", second.runtime_generation, second.observation_id,
        action, policy_category="external-effect")
    assert outcome is AUTHORIZED
    assert gateway.submit("runtime-1", policy_request) is DENIED
    assert backend.calls == 0

    outcome, expiring = gateway.build_request(
        "runtime-1", second.runtime_generation, second.observation_id, action)
    assert outcome is AUTHORIZED
    pending_before = dict(core._pending)
    clock.now += 1.0
    assert gateway.submit("runtime-1", expiring) is STALE_OBSERVATION
    assert core._pending == pending_before and backend.calls == 0

    old_generation = gateway.generation
    gateway.runtime_started("runtime-1")  # same name, new generation
    assert gateway.generation == old_generation + 1
    assert core.state is State.DISARMED
    assert gateway.submit("runtime-1", current) is STALE_OBSERVATION
    assert gateway.submit("runtime-1", expiring) is STALE_OBSERVATION
    assert backend.calls == 0
    fresh = gateway.observe("runtime-1")
    assert fresh.runtime_generation == gateway.generation
    assert gateway.build_request("runtime-1", fresh.runtime_generation,
                                 fresh.observation_id, action) == (DENIED, None)

    core.emergency_channel_heartbeat()
    assert core.arm_local()
    outcome, fresh_request = gateway.build_request(
        "runtime-1", fresh.runtime_generation, fresh.observation_id, action)
    assert outcome is AUTHORIZED
    clock.now += 0.6  # emergency heartbeat expires before observation
    assert gateway.submit("runtime-1", fresh_request) is DENIED
    assert core.state is State.DISARMED and backend.calls == 0

    gateway.runtime_started("runtime-2")
    core.emergency_channel_heartbeat()
    assert core.arm_local()
    runtime_observation = gateway.observe("runtime-2")
    outcome, runtime_request = gateway.build_request(
        "runtime-2", runtime_observation.runtime_generation,
        runtime_observation.observation_id, action)
    assert outcome is AUTHORIZED
    clock.now += 2.1
    core.emergency_channel_heartbeat()
    core.watchdog()
    assert core.state is State.DISARMED and core._runtime_id is None
    assert gateway.submit("runtime-2", runtime_request) is STALE_OBSERVATION
    assert backend.calls == 0

    # Capture time, not later ingestion time, controls UI freshness.
    class CaptureSource:
        value = {"source": "TRUSTED_CONTROL", "captured_at": 999999.0}

        def capture(self):
            return self.value

    clock.now = 500.0
    captured_backend = RecordingBackend()
    captured_core = Cerberus(clock=clock, heartbeat_timeout=100,
                             emergency_timeout=100, lease_ttl=100)
    captured_gateway = InputGateway(
        captured_core, captured_backend, clock, max_age=1,
        foreground=StableForeground(), capture_source=CaptureSource())
    captured_gateway.runtime_started("captured-runtime")
    captured_core.emergency_channel_heartbeat()
    assert captured_core.arm_local()
    old_capture = captured_gateway.capture_ui("captured-runtime")
    assert old_capture is not None
    clock.now += 1.1
    assert captured_gateway.observe("captured-runtime", capture=old_capture) is None
    assert captured_gateway.observe("captured-runtime", capture=old_capture) is None
    assert captured_gateway.worker_history == () and captured_backend.calls == 0
    fresh_capture = captured_gateway.capture_ui("captured-runtime")
    captured = captured_gateway.observe("captured-runtime", capture=fresh_capture)
    assert captured.observation.created_at == clock.now
    assert captured.payload["captured_at"] == 999999.0  # UI field is data.
    # Capture passes canonical preflight, then expires at the pending permit.
    outcome, expiring = captured_gateway.build_request(
        "captured-runtime", captured.observation.runtime_generation,
        captured.observation.observation_id, action)
    assert outcome is AUTHORIZED and expiring is not None
    original_hook = ActionWorker._before_atomic_start
    def expire_after_delivery(self):
        authorization = captured_gateway._active_authorization
        assert authorization is not None and not hasattr(authorization, "max_age")
        try:
            StartTicket(authorization, max_age=float("inf"))
        except TypeError:
            pass
        else:
            raise AssertionError("ticket accepted caller freshness override")
        clock.now += 1.1
    ActionWorker._before_atomic_start = expire_after_delivery
    try:
        assert captured_gateway.submit("captured-runtime", expiring) is STALE_OBSERVATION
    finally:
        ActionWorker._before_atomic_start = original_hook
    assert captured_backend.calls == 0
    assert captured_gateway.worker_history[-1].reaped
    assert captured_gateway._max_age == 1
    assert not hasattr(captured_gateway._current, "ingested_at")
    assert captured_gateway.build_request(
        "captured-runtime", captured.observation.runtime_generation,
        captured.observation.observation_id, action) == (STALE_OBSERVATION, None)

    must_fail(lambda: verify_sources({"safety/gateway.py": "f" * 64}))
    print("G06_STALE_OBSERVATION_OK")


if __name__ == "__main__":
    main()
