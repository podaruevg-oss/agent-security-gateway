"""G08 headless process-worker oracle; never touches the desktop."""

import ast
from dataclasses import replace
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sys
import threading
import time
import weakref

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = {
    "safety/action_content.py": "d4ff976c2dcd17f7591fa41ec0a23dbcc4c615dd22344163073234f9d1aa514d",
    "safety/gateway.py": "a7d336e5b5f5a2197b115ee1f4df93a7b0be68b5ef95789f1457b450c69b111d",
    "safety/action_worker.py": "badc4d07b7ad8d8825948abdb221be69df638937efe414932983fa48989b7736",
    "tests/worker_fixtures.py": "20faf3819d61d4d7436b6653eba208106a9629f1c4dd52275c16dbd6f3d85e8d",
    "safety/supervisor.py": "3aac5d3954977ef25a23ecd4b0250bc3b81ff50cb8f90d0d3fff655f775e45bc",
}


def verify_sources(expected=EXPECTED):
    for name, digest in expected.items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name


def main():
    verify_sources()
    try:
        verify_sources({"safety/action_worker.py": "0" * 64})
    except AssertionError:
        pass
    else:
        raise AssertionError("negative source-pin control failed")
    gateway_tree = ast.parse((ROOT / "safety/gateway.py").read_text(encoding="utf-8"))
    worker_tree = ast.parse((ROOT / "safety/action_worker.py").read_text(encoding="utf-8"))
    calls = lambda tree: [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                          and isinstance(n.func, ast.Attribute)
                          and n.func.attr == "perform"]
    assert len(calls(gateway_tree)) == 0, "direct gateway backend path"
    assert len(calls(worker_tree)) == 1, "worker can perform more than once"

    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    from worker_fixtures import (ContentBackend, CrashBackend, HungBackend,
                                 RecordingBackend)
    from safety.action_content import canonicalize_action, child_start_proof
    from safety.action_worker import ActionWorker, _worker_entry
    from safety.gateway import (ACTION_TIMEOUT, AUTHORIZED, BATCH_CANCELLED,
                                BATCH_LIMIT_EXCEEDED, BATCH_TIMEOUT,
                                CERBERUS_STOPPED, DENIED, EXECUTED,
                                FOREGROUND_CHANGED, STALE_OBSERVATION,
                                WORKER_FAILED, ActionRequest,
                                ForegroundIdentity, InputGateway)
    from safety.supervisor import (AuthorizationRecord, Cerberus, PermitBinding,
                                   PermitState, StartTicket, State)

    class Clock:
        now = 100.0

        def __call__(self):
            return self.now

    class Window:
        def __init__(self):
            self.value = ForegroundIdentity(101, 201, 301, 1)

        def snapshot(self):
            return self.value

    gateways = []

    def rig(backend=None, limit=3, duration=5.0, action_limit=1.0):
        clock, window = Clock(), Window()
        backend = backend if backend is not None else RecordingBackend()
        core = Cerberus(clock=clock, heartbeat_timeout=1000,
                        emergency_timeout=1000, lease_ttl=100)
        gateway = InputGateway(core, backend, clock, max_age=100,
                               foreground=window, max_actions=limit,
                               max_duration=duration,
                               per_action_limit=action_limit)
        gateway.runtime_started("runtime")
        core.emergency_channel_heartbeat()
        assert core.arm_local()
        observation = gateway.observe("runtime")
        assert observation is not None and gateway.batch_id
        gateways.append(gateway)

        def plan(name):
            return gateway.build_request(
                "runtime", observation.runtime_generation,
                observation.observation_id, ActionRequest(name, "synthetic"))

        def send(name):
            result, request = plan(name)
            return result if result is not AUTHORIZED else gateway.submit("runtime", request)

        return clock, window, backend, core, gateway, observation, plan, send

    def concurrent_submit(gateway, request):
        result = []
        thread = threading.Thread(
            target=lambda: result.append(gateway.submit("runtime", request)))
        thread.start()
        return thread, result

    def finish(thread, result, expected):
        thread.join(3)
        assert not thread.is_alive() and result == [expected], result

    # Normal action: one child, one backend call, child joined.
    _, _, backend, core, gateway, observation, plan, send = rig()
    assert send("one") is EXECUTED
    assert backend.calls == 1
    assert len(gateway.worker_history) == 1
    assert gateway.worker_history[0].pid and gateway.worker_history[0].reaped
    assert gateway.worker_history[0].exitcode == 0

    # The broker rejects live mutable aliases before a lease is issued.
    _, _, content_backend, content_core, content_gateway, content_observation, _, _ = rig(
        ContentBackend())
    pending_before = len(content_core._pending)
    shared = ["original"]
    for arguments in ((shared,), ({"nested": shared},), ({"set"},),
                      (bytearray(b"mutable"),), (object(),), (shared, shared)):
        decision, request = content_gateway.build_request(
            "runtime", content_observation.runtime_generation,
            content_observation.observation_id,
            ActionRequest("mutable", "synthetic", arguments))
        assert decision is DENIED and request is None
    shared.append("changed")
    assert len(content_core._pending) == pending_before
    assert content_backend.calls == 0

    # A plain START reply, copied proof, wrong context, or early release is
    # never accepted by the disposable entry protocol.
    class FakeSender:
        def __init__(self):
            self.messages = []
        def send(self, message):
            self.messages.append(message)
        def close(self):
            pass
    class FakeReceiver:
        def __init__(self, sender, first, reply):
            self.sender, self.first, self.reply, self.count = sender, first, reply, 0
        def poll(self, timeout):
            return True
        def recv(self):
            self.count += 1
            return self.first if self.count == 1 else self.reply(self.sender.messages)
        def close(self):
            pass
    class FakeStop:
        def __init__(self, stopped=False):
            self.stopped = stopped
        def is_set(self):
            return self.stopped
    ipc_action, ipc_content = canonicalize_action(ActionRequest("ipc", "synthetic"))
    ipc_key, ipc_token = secrets.token_bytes(32), "a" * 64
    ipc_backend = RecordingBackend()
    ipc_tag = type(ipc_backend).__module__ + "." + type(ipc_backend).__qualname__
    def probe_ipc(first, reply, *, key=ipc_key, action=ipc_action,
                  content=ipc_content, backend=ipc_backend, tag=ipc_tag,
                  generation=1, stopped=False):
        sender = FakeSender()
        receiver = FakeReceiver(sender, first, reply)
        _worker_entry(backend, action, content, key, tag, generation,
                      sender, receiver, FakeStop(stopped), time.monotonic() + 1)
        assert backend.calls == 0
    permit = ("permit", ipc_token)
    probe_ipc(("start", ipc_token), lambda _: ("start", ipc_token))
    probe_ipc(permit, lambda _: ("start", ipc_token))
    probe_ipc(permit, lambda _: ("start", ipc_token, b"forged"))
    prior_nonce = b"0" * 32
    probe_ipc(permit, lambda _: ("start", ipc_token, child_start_proof(
        ipc_key, ipc_token, prior_nonce, os.getpid(), 1, ipc_content, ipc_tag)))
    probe_ipc(permit, lambda messages: ("start", ipc_token, child_start_proof(
        ipc_key, ipc_token, messages[-1][2], os.getpid() + 1,
        1, ipc_content, ipc_tag)))
    probe_ipc(permit, lambda messages: ("start", ipc_token, child_start_proof(
        ipc_key, ipc_token, messages[-1][2], os.getpid(),
        2, ipc_content, ipc_tag)))
    probe_ipc(permit, lambda messages: ("start", ipc_token, child_start_proof(
        ipc_key, ipc_token, messages[-1][2], os.getpid(), 1,
        canonicalize_action(ActionRequest("other", "synthetic"))[1], ipc_tag)))
    probe_ipc(permit, lambda _: ("start", ipc_token), tag="wrong.backend")
    probe_ipc(permit, lambda _: ("start", ipc_token),
              action=ActionRequest("other", "synthetic"))
    probe_ipc(permit, lambda _: ("start", ipc_token), stopped=True)

    immutable = ActionRequest("immutable", "synthetic", (("original", 7, True),))
    decision, request = content_gateway.build_request(
        "runtime", content_observation.runtime_generation,
        content_observation.observation_id, immutable)
    assert decision is AUTHORIZED and request.action is not immutable
    expected_content = canonicalize_action(immutable)[1]
    assert request.action_content == expected_content
    assert content_gateway.submit("runtime", request) is EXECUTED
    assert content_backend.content == expected_content

    # Even object.__setattr__ on a frozen request cannot rebind a spent lease.
    _, _, content_backend, _, content_gateway, content_observation, _, _ = rig(
        ContentBackend())
    decision, request = content_gateway.build_request(
        "runtime", content_observation.runtime_generation,
        content_observation.observation_id,
        ActionRequest("pre-submit", "synthetic", ("original",)))
    assert decision is AUTHORIZED
    object.__setattr__(request.action, "arguments", ("changed",))
    assert content_gateway.submit("runtime", request) is DENIED
    assert content_backend.calls == 0

    # The child also checks the action bytes at its launch and call boundaries.
    _, _, content_backend, _, content_gateway, content_observation, _, _ = rig(
        ContentBackend())
    decision, request = content_gateway.build_request(
        "runtime", content_observation.runtime_generation,
        content_observation.observation_id,
        ActionRequest("pre-child", "synthetic", ("original",)))
    assert decision is AUTHORIZED
    before_launch = ActionWorker._before_child_launch
    def swap_at_launch(self):
        object.__setattr__(self._action, "arguments", ("changed",))
    ActionWorker._before_child_launch = swap_at_launch
    try:
        assert content_gateway.submit("runtime", request) is WORKER_FAILED
    finally:
        ActionWorker._before_child_launch = before_launch
    assert content_backend.calls == 0

    once_backend = RecordingBackend()
    once = ActionWorker(once_backend, ActionRequest("single", "synthetic"))
    once_binding = PermitBinding(
        "runtime", observation.runtime_generation, observation.observation_id,
        (observation.foreground.window_id, observation.foreground.process_id,
         observation.foreground.process_birth, observation.foreground.revision),
        gateway.batch_id)
    try:
        once.run(1.0, lambda: None, core, once_binding)
    except TypeError:
        pass
    else:
        raise AssertionError("direct worker accepted a local binding")
    assert once_backend.calls == 0
    assert not hasattr(gateway, "_start_key")
    assert not hasattr(core, "_gateway_key")
    assert not hasattr(core, "make_start_ticket")

    # Emergency/disarm must neither traverse nor destroy populated registries
    # while dispatch_lock is held. Destructors are a positive control.
    class NoTraversal(dict):
        def values(self):
            raise AssertionError("emergency traversed permit registry")
        def items(self):
            raise AssertionError("emergency traversed permit registry")
        def __iter__(self):
            raise AssertionError("emergency traversed permit registry")
        def clear(self):
            raise AssertionError("emergency cleared registry")
    destroyed_inside = []
    destroyed_total = [0]
    class Probe:
        def __init__(self, owner):
            self.owner = weakref.ref(owner)
        def __del__(self):
            destroyed_total[0] += 1
            owner = self.owner()
            if owner is not None and owner.dispatch_lock._is_owned():
                destroyed_inside.append(True)
    guard = Cerberus(clock=Clock())
    pending = NoTraversal({str(i): Probe(guard) for i in range(10000)})
    tickets = NoTraversal({str(i): Probe(guard) for i in range(10000)})
    permits = NoTraversal({str(i): Probe(guard) for i in range(10000)})
    guard._pending, guard._tickets, guard._action_permits = pending, tickets, permits
    guard.emergency_stop()
    guard.disarm()
    guard.emergency_channel_failed()
    assert guard._pending is pending and guard._tickets is tickets
    assert guard._action_permits is permits and not destroyed_inside
    assert len(guard._pending) == len(guard._tickets) == len(guard._action_permits) == 10000
    guard._pending, guard._tickets, guard._action_permits = {}, {}, {}
    pending = tickets = permits = None  # Positive control: destruction after lock.
    assert destroyed_total[0] == 30000 and not destroyed_inside
    revoke_tree = ast.parse((ROOT / "safety/supervisor.py").read_text(encoding="utf-8"))
    revoke = next(n for n in ast.walk(revoke_tree)
                  if isinstance(n, ast.FunctionDef) and n.name == "_revoke")
    assert not any(isinstance(n, (ast.For, ast.While, ast.comprehension))
                   for n in ast.walk(revoke))
    forged_action = ActionRequest("forged", "synthetic")
    forged_worker = ActionWorker(once_backend, forged_action,
                                 b"forged", b"0" * 32, "forged.backend")
    fake_authorization = AuthorizationRecord(
        gateway, once_binding, gateway.build_request(
            "runtime", observation.runtime_generation,
            observation.observation_id, forged_action)[1].lease,
        "synthetic", "forged", gateway._current, gateway._batch,
        forged_action, b"forged", once_backend, "forged.backend",
        forged_worker, b"0" * 32, threading.get_ident(),
        gateway.generation,
        gateway._current.control_version, core._epoch)
    fake_ticket = StartTicket(fake_authorization)
    forged_report = forged_worker.run(1.0, lambda: None, core, fake_ticket)
    assert forged_report.outcome == "DENIED" and once_backend.calls == 0
    try:
        forged_worker.run(1.0, lambda: None, core, fake_ticket)
    except RuntimeError:
        pass
    else:
        raise AssertionError("disposable worker restarted")
    assert once_backend.calls == 0

    # Exactly N actions; dynamic and preplanned N+1 cannot create a worker.
    _, _, backend, _, gateway, _, plan, send = rig(limit=2)
    requests = [plan(str(i))[1] for i in range(3)]
    assert all(requests)
    assert gateway.submit("runtime", requests[0]) is EXECUTED
    assert gateway.submit("runtime", requests[1]) is EXECUTED
    assert gateway.submit("runtime", requests[2]) is BATCH_LIMIT_EXCEEDED
    assert send("added") is BATCH_LIMIT_EXCEEDED
    assert backend.calls == 2 and len(gateway.worker_history) == 2

    # Timeout before creation and during a child that never returns.
    clock, _, backend, core, gateway, _, plan, send = rig()
    _, request = plan("too-late")
    expiry = request.lease.expires_at
    clock.now += 5
    assert gateway.submit("runtime", request) is BATCH_TIMEOUT
    assert not gateway.worker_history and backend.calls == 0
    assert core._pending[request.lease.token].expires_at == expiry
    hung = HungBackend()
    _, _, _, _, gateway, _, plan, send = rig(hung, action_limit=1.0)
    _, request = plan("hang")
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    assert gateway.active_worker_pid is not None
    assert any(child.pid == gateway.active_worker_pid
               for child in multiprocessing.active_children())
    finish(thread, result, ACTION_TIMEOUT)
    assert hung.calls == 1 and gateway.worker_history[-1].reaped
    assert gateway.submit("runtime", request) is ACTION_TIMEOUT
    assert len(gateway.worker_history) == 1 and hung.calls == 1

    # Explicit cancellation is immediate while the child is hung.
    hung = HungBackend()
    _, _, _, _, gateway, _, plan, send = rig(hung)
    _, request = plan("cancel")
    batch_id = gateway.batch_id
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    assert [p.state for p in gateway._core._action_permits.values()] == [PermitState.STARTED]
    started = time.monotonic()
    assert gateway.cancel_batch(batch_id)
    assert gateway.cancel_batch(batch_id)  # idempotent before settlement
    finish(thread, result, BATCH_CANCELLED)
    assert time.monotonic() - started < 0.8
    assert gateway.submit("runtime", request) is BATCH_CANCELLED
    assert hung.calls == 1 and len(gateway.worker_history) == 1
    assert gateway.cancel_batch(batch_id)  # terminal cancellation stays idempotent

    # Waiter notification is outside dispatch_lock; the scalar flag commits
    # under it so START cannot slip through the notification interval.
    _, _, _, notice_core, notice_gateway, _, _, _ = rig()
    original_set = notice_gateway._batch.cancelled.set
    def checked_set():
        assert not notice_core.dispatch_lock._is_owned()
        original_set()
    notice_gateway._batch.cancelled.set = checked_set
    assert notice_gateway.cancel_batch(notice_gateway.batch_id)
    assert notice_gateway._batch.cancelled_flag

    # Deterministic pre-permit race: cancel commits before dispatch issuance.
    original_before_permit = ActionWorker._before_permit
    for stop_kind, expected in (("cancel", BATCH_CANCELLED),
                                ("f12", CERBERUS_STOPPED),
                                ("disarm", DENIED)):
        entered, release = threading.Event(), threading.Event()

        def pause_before_permit(self):
            entered.set()
            assert release.wait(2)

        ActionWorker._before_permit = pause_before_permit
        try:
            _, _, race_backend, race_core, race_gateway, _, race_plan, _ = rig()
            _, race_request = race_plan("pre-permit-" + stop_kind)
            race_thread, race_result = concurrent_submit(race_gateway, race_request)
            assert entered.wait(2)
            assert race_gateway.active_worker_pid is not None
            if stop_kind == "cancel":
                assert race_gateway.cancel_batch(race_gateway.batch_id)
            elif stop_kind == "f12":
                race_core.emergency_stop()
            else:
                race_core.disarm()
            release.set()
            finish(race_thread, race_result, expected)
            assert race_backend.calls == 0
            assert len(race_gateway.worker_history) == 1
            assert race_gateway.worker_history[0].reaped
            assert race_gateway.submit("runtime", race_request) is expected
            assert race_backend.calls == 0
        finally:
            release.set()
            ActionWorker._before_permit = original_before_permit

    # A foreground source stalled inside snapshot cannot hold Cerberus's
    # control lock. F12 finishes while the snapshot barrier remains closed.
    _, window, blocked_backend, blocked_core, blocked_gateway, _, blocked_plan, _ = rig()
    _, blocked_request = blocked_plan("blocked-foreground")
    snapshot_entered, snapshot_release = threading.Event(), threading.Event()
    def blocked_snapshot():
        snapshot_entered.set()
        snapshot_release.wait()
        return window.value
    window.snapshot = blocked_snapshot
    blocked_thread, blocked_result = concurrent_submit(blocked_gateway, blocked_request)
    try:
        assert snapshot_entered.wait(2)
        emergency_done = threading.Event()
        def stop_emergency():
            blocked_core.emergency_stop()
            emergency_done.set()
        emergency_thread = threading.Thread(target=stop_emergency)
        emergency_thread.start()
        assert emergency_done.wait(0.5), "F12 waited for foreground snapshot"
        emergency_thread.join(1)
        assert not emergency_thread.is_alive()
    finally:
        snapshot_release.set()
    blocked_thread.join(3)
    assert not blocked_thread.is_alive()
    assert blocked_result == [CERBERUS_STOPPED], blocked_result
    assert blocked_backend.calls == 0 and not blocked_gateway.worker_history

    # Preflight succeeds, then cancellation wins before the atomic commit.
    original_before_commit = ActionWorker._before_permit_commit
    commit_entered, commit_release = threading.Event(), threading.Event()
    def pause_before_commit(self):
        commit_entered.set()
        assert commit_release.wait(2)
    ActionWorker._before_permit_commit = pause_before_commit
    try:
        _, _, commit_backend, _, commit_gateway, _, commit_plan, _ = rig()
        _, commit_request = commit_plan("cancel-before-commit")
        commit_thread, commit_result = concurrent_submit(commit_gateway, commit_request)
        assert commit_entered.wait(2)
        assert commit_gateway.cancel_batch(commit_gateway.batch_id)
        commit_release.set()
        finish(commit_thread, commit_result, BATCH_CANCELLED)
        assert commit_backend.calls == 0
        assert commit_gateway.worker_history[-1].reaped
    finally:
        commit_release.set()
        ActionWorker._before_permit_commit = original_before_commit

    # Delivery is not authority: the worker has a PENDING token, then cancel
    # wins before the trusted consume/start transition.
    original_before_consume = ActionWorker._before_permit_consume
    for stop_kind, expected in (("cancel", BATCH_CANCELLED),
                                ("f12", CERBERUS_STOPPED),
                                ("disarm", DENIED),
                                ("restart", STALE_OBSERVATION)):
        consume_entered, consume_release = threading.Event(), threading.Event()
        def pause_before_consume(self):
            consume_entered.set()
            assert consume_release.wait(2)
        ActionWorker._before_permit_consume = pause_before_consume
        try:
            _, _, pending_backend, pending_core, pending_gateway, _, pending_plan, _ = rig()
            _, pending_request = pending_plan("pending-" + stop_kind)
            pending_thread, pending_result = concurrent_submit(pending_gateway, pending_request)
            assert consume_entered.wait(2)
            permits = list(pending_core._action_permits.values())
            assert len(permits) == 1 and permits[0].state is PermitState.PENDING
            if stop_kind == "cancel":
                assert pending_gateway.cancel_batch(pending_gateway.batch_id)
            elif stop_kind == "f12":
                pending_core.emergency_stop()
            elif stop_kind == "restart":
                restart_thread = threading.Thread(
                    target=lambda: pending_gateway.runtime_started("runtime"))
                restart_thread.start()
                assert pending_gateway._runtime_invalidation.wait(0.5)
            else:
                pending_core.disarm()
            assert permits[0].state is PermitState.PENDING  # epoch/event invalidation is O(1)
            consume_release.set()
            finish(pending_thread, pending_result, expected)
            if stop_kind == "restart":
                restart_thread.join(2)
                assert not restart_thread.is_alive()
            assert pending_backend.calls == 0
            assert pending_gateway.worker_history[-1].reaped
        finally:
            consume_release.set()
            ActionWorker._before_permit_consume = original_before_consume

    # A genuine ticket appears only inside submit after its lease and policy
    # checks. Other workers, reconstructed tickets, and replay cannot use it.
    _, _, replay_backend, replay_core, replay_gateway, replay_observation, replay_plan, _ = rig()
    _, replay_request = replay_plan("canonical")
    seen = []
    original_before_consume = ActionWorker._before_permit_consume
    def inspect_ticket(self):
        ticket = next(iter(replay_core._tickets.values()))
        token = next(iter(replay_core._action_permits))
        seen.append((ticket, token))
        assert ticket.authorization.worker is self
        assert replay_core.consume_action_permit("forged", ticket) is False
        other_worker = ActionWorker(replay_backend, replay_request.action)
        try:
            other_worker.run(1.0, lambda: None, replay_core, ticket)
        except TypeError:
            pass
        else:
            raise AssertionError("direct worker stole genuine ticket")
        for wrong_backend, wrong_action in (
                (RecordingBackend(), replay_request.action),
                (replay_backend, ActionRequest("other", "synthetic"))):
            try:
                ActionWorker(wrong_backend, wrong_action).run(
                    1.0, lambda: None, replay_core, ticket)
            except TypeError:
                pass
            else:
                raise AssertionError("ticket crossed action/backend identity")
        clone = StartTicket(ticket.authorization)
        assert replay_core.grant_action_permit(clone, lambda: None) == ("DENIED", None)
        wire = json.loads(json.dumps({
            "authorization_id": id(ticket.authorization),
            "runtime_generation": ticket.authorization.runtime_generation}))
        reconstructed = StartTicket(replace(
            ticket.authorization, runtime_generation=wire["runtime_generation"]))
        assert replay_core.grant_action_permit(
            reconstructed, lambda: None) == ("DENIED", None)
        stale_generation = StartTicket(replace(
            ticket.authorization, runtime_generation=wire["runtime_generation"] + 1))
        assert replay_core.grant_action_permit(
            stale_generation, lambda: None) == ("DENIED", None)
        foreign_core = Cerberus(clock=replay_core._clock)
        assert foreign_core.grant_action_permit(ticket, lambda: None) == ("DENIED", None)
        assert replay_backend.calls == 0
    ActionWorker._before_permit_consume = inspect_ticket
    try:
        assert replay_gateway.submit("runtime", replay_request) is EXECUTED
    finally:
        ActionWorker._before_permit_consume = original_before_consume
    ticket, token = seen[0]
    assert replay_backend.calls == 1
    assert not replay_core.consume_action_permit(token, ticket)
    assert replay_core.grant_action_permit(ticket, lambda: None) == ("DENIED", None)
    assert not replay_core._tickets and not replay_core._authorizations

    # START checks live count and duration after canonical preflight.
    for change, expected in (("count", BATCH_LIMIT_EXCEEDED),
                             ("deadline", BATCH_TIMEOUT)):
        clock, _, batch_backend, _, batch_gateway, _, batch_plan, _ = rig(limit=1)
        _, pending_request = batch_plan(change)
        original_before_consume = ActionWorker._before_atomic_start
        def exhaust_after_delivery(self):
            if change == "count":
                batch_gateway._batch.action_index = 1
            else:
                clock.now += 5
        ActionWorker._before_atomic_start = exhaust_after_delivery
        try:
            assert batch_gateway.submit("runtime", pending_request) is expected
        finally:
            ActionWorker._before_atomic_start = original_before_consume
        assert batch_backend.calls == 0

    # Stop transitions at the last possible pre-START test boundary serialize
    # with PENDING -> STARTED; no child perform call is made.
    for stop_kind, expected in (("cancel", BATCH_CANCELLED),
                                ("f12", CERBERUS_STOPPED),
                                ("disarm", DENIED)):
        _, _, stop_backend, stop_core, stop_gateway, _, stop_plan, _ = rig()
        _, stop_request = stop_plan("start-race-" + stop_kind)
        original_hook = ActionWorker._before_atomic_start
        def stop_at_start(self):
            if stop_kind == "cancel":
                assert stop_gateway.cancel_batch(stop_gateway.batch_id)
            elif stop_kind == "f12":
                stop_core.emergency_stop()
            else:
                stop_core.disarm()
        ActionWorker._before_atomic_start = stop_at_start
        try:
            assert stop_gateway.submit("runtime", stop_request) is expected
        finally:
            ActionWorker._before_atomic_start = original_hook
        assert stop_backend.calls == 0

    # Emergency and disarm both terminate the active child; F12 wins.
    hung = HungBackend()
    _, _, _, core, gateway, _, plan, send = rig(hung)
    _, request = plan("f12")
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    assert [p.state for p in core._action_permits.values()] == [PermitState.STARTED]
    f12_started = time.monotonic()
    core.emergency_stop()
    assert time.monotonic() - f12_started < 0.5
    finish(thread, result, CERBERUS_STOPPED)
    assert gateway.submit("runtime", request) is CERBERUS_STOPPED
    assert hung.calls == 1 and len(gateway.worker_history) == 1

    hung = HungBackend()
    _, _, _, core, gateway, _, plan, send = rig(hung)
    _, request = plan("disarm")
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    core.disarm()
    finish(thread, result, DENIED)
    assert gateway.submit("runtime", request) is DENIED
    assert hung.calls == 1 and len(gateway.worker_history) == 1

    # Fake clock advances during a hung child; no long wall-clock sleep.
    hung = HungBackend()
    clock, _, _, _, gateway, _, plan, send = rig(hung)
    _, request = plan("deadline")
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    clock.now += 5
    finish(thread, result, BATCH_TIMEOUT)
    assert gateway.submit("runtime", request) is BATCH_TIMEOUT
    assert hung.calls == 1 and len(gateway.worker_history) == 1

    # Restart invalidates the generation and cannot leave a child running.
    hung = HungBackend()
    _, _, _, core, gateway, _, plan, send = rig(hung)
    _, request = plan("restart")
    thread, result = concurrent_submit(gateway, request)
    assert hung.entered.wait(2)
    restart = threading.Thread(target=lambda: gateway.runtime_started("runtime"))
    restart.start()
    finish(thread, result, STALE_OBSERVATION)
    restart.join(3)
    assert not restart.is_alive() and core.state is State.DISARMED
    assert gateway.submit("runtime", request) is STALE_OBSERVATION
    assert hung.calls == 1 and len(gateway.worker_history) == 1

    # Child crash is terminal; no automatic restart.
    crashed = CrashBackend()
    _, _, _, _, gateway, _, plan, send = rig(crashed)
    _, request = plan("crash")
    assert gateway.submit("runtime", request) is WORKER_FAILED
    assert gateway.submit("runtime", request) is WORKER_FAILED
    assert crashed.calls == 1 and len(gateway.worker_history) == 1
    assert gateway.worker_history[0].reaped

    # Every pre-worker boundary rejects before process creation.
    _, _, backend, _, gateway, _, plan, send = rig()
    _, stale = plan("stale")
    gateway.observe("runtime")
    assert gateway.submit("runtime", stale) is STALE_OBSERVATION
    assert backend.calls == 0 and not gateway.worker_history

    _, window, backend, _, gateway, _, plan, send = rig()
    _, focus = plan("focus")
    window.value = ForegroundIdentity(102, 201, 301, 2)
    assert gateway.submit("runtime", focus) is FOREGROUND_CHANGED
    assert backend.calls == 0 and not gateway.worker_history

    _, _, backend, _, gateway, _, plan, send = rig()
    _, valid = plan("lease")
    forged = replace(valid, lease=replace(valid.lease, token="invalid"))
    assert gateway.submit("runtime", forged) is DENIED
    assert backend.calls == 0 and not gateway.worker_history

    # Legacy action-only calls and batch-id forgery cannot reach the worker.
    assert gateway.submit("runtime", ActionRequest("legacy", "synthetic")) is STALE_OBSERVATION
    assert gateway.submit("runtime", replace(valid, batch_id="wrong")) is STALE_OBSERVATION
    assert backend.calls == 0 and not gateway.worker_history

    _, _, backend, core, gateway, _, plan, send = rig()
    _, request = plan("f12-priority")
    assert gateway.cancel_batch(gateway.batch_id)
    core.emergency_stop()
    assert gateway.submit("runtime", request) is CERBERUS_STOPPED
    assert backend.calls == 0 and not gateway.worker_history

    for bad in (0, 9, True):
        try:
            rig(limit=bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid action count accepted")
    for bad in (0, 5.1):
        try:
            rig(duration=bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid duration accepted")

    reports = [report for gateway in gateways for report in gateway.worker_history]
    assert reports and all(report.reaped for report in reports)
    assert all(gateway.active_worker_pid is None for gateway in gateways)
    orphans = [child.pid for child in multiprocessing.active_children()
               if child.name == "Cerberus Disposable Action"]
    assert orphans == [], orphans

    # Required negative control: arbitrary broker-local launch arguments are
    # still able to impersonate a broker-owned child. Keep this red until the
    # child can validate authority against an independent protected broker.
    forged_backend = RecordingBackend()
    forged_tag = type(forged_backend).__module__ + "." + type(forged_backend).__qualname__
    forged_key = secrets.token_bytes(32)
    forged_sender = FakeSender()
    forged_receiver = FakeReceiver(
        forged_sender, permit,
        lambda messages: ("start", ipc_token, child_start_proof(
            forged_key, ipc_token, messages[-1][2], os.getpid(),
            1, ipc_content, forged_tag)))
    _worker_entry(forged_backend, ipc_action, ipc_content, forged_key,
                  forged_tag, 1, forged_sender, forged_receiver,
                  FakeStop(), time.monotonic() + 1)
    assert forged_backend.calls == 0, "direct self-minted child launch bypasses START"
    print("G08_BATCH_WORKER_OK; ORPHAN_WORKERS=0")


if __name__ == "__main__":
    main()
