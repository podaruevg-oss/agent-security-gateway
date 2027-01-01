"""The sole Cerberus-owned dispatch path for future physical input.

This module contains no physical input implementation. A request is bound to
one synthetic observation and one short-lived Cerberus lease before dispatch.
"""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import math
import secrets
import threading
import time
from typing import Callable, Protocol

from safety.action_content import ActionRequest, canonicalize_action
from safety.action_worker import ActionWorker, WorkerReport
from safety.supervisor import (AuthorizationRecord, Cerberus, Lease,
                               PermitBinding, StartTicket, State)


class Result(str, Enum):
    AUTHORIZED = "AUTHORIZED"
    EXECUTED = "EXECUTED"
    DENIED = "DENIED"
    STALE_OBSERVATION = "STALE_OBSERVATION"
    FOREGROUND_CHANGED = "FOREGROUND_CHANGED"
    REOBSERVE_REQUIRED = "REOBSERVE_REQUIRED"
    BATCH_LIMIT_EXCEEDED = "BATCH_LIMIT_EXCEEDED"
    BATCH_TIMEOUT = "BATCH_TIMEOUT"
    BATCH_CANCELLED = "BATCH_CANCELLED"
    CERBERUS_STOPPED = "CERBERUS_STOPPED"
    ACTION_TIMEOUT = "ACTION_TIMEOUT"
    WORKER_FAILED = "WORKER_FAILED"

    def __bool__(self) -> bool:
        return self is Result.EXECUTED


AUTHORIZED = Result.AUTHORIZED
EXECUTED = Result.EXECUTED
DENIED = Result.DENIED
STALE_OBSERVATION = Result.STALE_OBSERVATION
FOREGROUND_CHANGED = Result.FOREGROUND_CHANGED
REOBSERVE_REQUIRED = Result.REOBSERVE_REQUIRED
BATCH_LIMIT_EXCEEDED = Result.BATCH_LIMIT_EXCEEDED
BATCH_TIMEOUT = Result.BATCH_TIMEOUT
BATCH_CANCELLED = Result.BATCH_CANCELLED
CERBERUS_STOPPED = Result.CERBERUS_STOPPED
ACTION_TIMEOUT = Result.ACTION_TIMEOUT
WORKER_FAILED = Result.WORKER_FAILED


@dataclass(frozen=True)
class ForegroundIdentity:
    window_id: int
    process_id: int
    process_birth: int
    revision: int


@dataclass(frozen=True)
class Observation:
    observation_id: str
    runtime_generation: int
    sequence: int
    created_at: float
    foreground: ForegroundIdentity
    control_version: int


class CaptureHandle:
    """Opaque one-use handle; trusted capture facts stay in the broker."""

    __slots__ = ()


@dataclass(frozen=True)
class _CaptureRecord:
    runtime_id: str
    runtime_generation: int
    captured_at: float
    foreground: ForegroundIdentity
    control_version: int
    payload: object


@dataclass(frozen=True)
class DispatchRequest:
    runtime_generation: int
    observation_id: str
    action: ActionRequest
    lease: Lease
    policy_category: str
    batch_id: str
    action_content: bytes


@dataclass
class BatchContext:
    batch_id: str
    runtime_generation: int
    observation_id: str
    max_actions: int
    started_at: float
    deadline: float
    cancelled: threading.Event = field(default_factory=threading.Event)
    cancelled_flag: bool = False
    action_index: int = 0
    terminal: Result | None = None


class InputBackend(Protocol):
    """One atomic input step; UI waiting belongs in a later observation."""

    def perform(self, action: ActionRequest) -> bool: ...


class ForegroundSource(Protocol):
    """Revision must increase on every focus transition, including A-B-A."""

    def snapshot(self) -> ForegroundIdentity | None: ...


class CaptureSource(Protocol):
    """Broker-injected source; capture() takes fresh UI data now, never cached."""

    def capture(self) -> object: ...


class UnavailableForeground:
    """Production default until a separately reviewed Windows tracker exists."""

    def snapshot(self) -> None:
        return None


class DenyBackend:
    def perform(self, action: ActionRequest) -> bool:
        return False


class InputGateway:
    """Canonical broker dispatcher; one disposable worker per action."""

    def __init__(self, core: Cerberus, backend: InputBackend | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 max_age: float = 2.0,
                 foreground: ForegroundSource | None = None,
                 capture_source: CaptureSource | None = None,
                 max_actions: int = 8, max_duration: float = 5.0,
                 per_action_limit: float = 1.0,
                 foreground_timeout: float = 0.1):
        if (any(type(value) not in (int, float) or not math.isfinite(value)
                for value in (max_age, max_duration, per_action_limit,
                              foreground_timeout))
                or max_age <= 0 or type(max_actions) is not int
                or not 1 <= max_actions <= 8
                or not 0 < max_duration <= 5.0
                or not 0 < per_action_limit <= 5.0
                or not 0 < foreground_timeout <= 1.0):
            raise ValueError("invalid observation or batch limits")
        self._core = core
        self._core.bind_gateway(self)
        self._backend = backend if backend is not None else DenyBackend()
        self._foreground = foreground if foreground is not None else UnavailableForeground()
        self._foreground_timeout = foreground_timeout
        self._foreground_pending: threading.Thread | None = None
        self._capture_source = capture_source
        self._clock = clock
        self._max_age = max_age
        self._max_actions = max_actions
        self._max_duration = max_duration
        self._per_action_limit = per_action_limit
        self._lock = threading.RLock()
        self._generation = 0
        self._sequence = 0
        self._runtime_id: str | None = None
        self._current: Observation | None = None
        self._foreground_control: ForegroundIdentity | None = None
        self._foreground_version = 0
        self._captures: dict[CaptureHandle, _CaptureRecord] = {}
        self._batch_aborted = False
        self._batch: BatchContext | None = None
        self._active_worker: ActionWorker | None = None
        self._worker_history: list[WorkerReport] = []
        self._runtime_invalidation = threading.Event()
        self._active_authorization: AuthorizationRecord | None = None
        self._active_action: ActionRequest | None = None

    def _trusted_now(self) -> float:
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError("trusted clock returned an invalid value")
        return float(now)

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def runtime_started(self, runtime_id: str) -> None:
        self._runtime_invalidation.set()
        if self._active_worker is not None:
            self._active_worker.stop()
        with self._lock:
            self._core.runtime_started(runtime_id)
            self._generation += 1
            self._sequence = 0
            self._runtime_id = runtime_id or None
            self._current = None
            self._foreground_control = None
            self._foreground_version += 1
            self._captures.clear()
            self._batch_aborted = False
            self._batch = None
            self._runtime_invalidation = threading.Event()

    def runtime_crashed(self) -> None:
        self._runtime_invalidation.set()
        if self._active_worker is not None:
            self._active_worker.stop()
        with self._lock:
            self._core.runtime_crashed()
            self._runtime_id = None
            self._current = None
            self._foreground_control = None
            self._foreground_version += 1
            self._captures.clear()
            self._batch_aborted = False
            self._batch = None
            self._runtime_invalidation = threading.Event()

    @staticmethod
    def _valid_foreground(value: object) -> bool:
        return (type(value) is ForegroundIdentity
                and type(value.window_id) is int and value.window_id > 0
                and type(value.process_id) is int and value.process_id > 0
                and type(value.process_birth) is int and value.process_birth > 0
                and type(value.revision) is int and value.revision >= 0)

    def _read_foreground(self) -> ForegroundIdentity | None:
        # Snapshot may be a blocking OS/UI call. Never make emergency stop or
        # the dispatch lock wait for it; one daemon probe at most may linger.
        if self._foreground_pending is not None and self._foreground_pending.is_alive():
            return None
        result: list[object] = []
        def probe():
            try:
                result.append(self._foreground.snapshot())
            except BaseException:
                result.append(None)
        thread = threading.Thread(target=probe, name="Cerberus foreground probe", daemon=True)
        self._foreground_pending = thread
        thread.start()
        thread.join(self._foreground_timeout)
        if thread.is_alive() or len(result) != 1:
            return None
        value = result[0]
        return value if self._valid_foreground(value) else None

    def _record_foreground(self, value: ForegroundIdentity | None) -> int:
        """Publish a sampled control change; no OS call occurs under this lock."""
        with self._core.dispatch_lock:
            if value != self._foreground_control:
                self._foreground_control = value
                self._foreground_version += 1
            return self._foreground_version

    def _foreground_result(self) -> Result | None:
        if self._batch_aborted:
            return REOBSERVE_REQUIRED
        current = self._current
        foreground = self._read_foreground()
        version = self._record_foreground(foreground)
        emergency = self._emergency_result()
        if emergency is not None:
            return emergency
        if (current is None or foreground != current.foreground
                or version != current.control_version):
            self._batch_aborted = True
            return FOREGROUND_CHANGED
        return None

    def capture_ui(self, runtime_id: str) -> CaptureHandle | None:
        """Create a trusted capture envelope in the broker at capture time."""
        with self._lock:
            self._core.watchdog()
            if (self._capture_source is None or not runtime_id
                    or runtime_id != self._runtime_id
                    or self._core._runtime_id != runtime_id):
                return None
            foreground = self._read_foreground()
            if foreground is None:
                return None
            version = self._record_foreground(foreground)
            self._captures.clear()  # A failed new capture cannot leave an older handle usable.
            captured_at = self._trusted_now()  # Before the source can block.
            try:
                from safety.provenance import ScreenObservationAdapter
                payload = ScreenObservationAdapter.freeze_raw(
                    self._capture_source.capture())
            except Exception:
                return None
            completed_at = self._trusted_now()
            final_foreground = self._read_foreground()
            final_version = self._record_foreground(final_foreground)
            if (completed_at < captured_at
                    or completed_at - captured_at >= self._max_age
                    or final_foreground != foreground
                    or final_version != version):
                return None
            handle = CaptureHandle()
            self._captures[handle] = _CaptureRecord(
                runtime_id, self._generation, captured_at, foreground, version, payload)
            return handle

    def observe(self, runtime_id: str, *, capture: CaptureHandle | None = None):
        """Publish metadata or one still-fresh, capture-bound UI envelope."""
        with self._lock:
            self._core.watchdog()
            if (not runtime_id or runtime_id != self._runtime_id
                    or self._core._runtime_id != runtime_id):
                return None
            foreground = self._read_foreground()
            if foreground is None:
                return None
            version = self._record_foreground(foreground)
            record = None
            if capture is not None:
                if type(capture) is not CaptureHandle:
                    return None
                record = self._captures.pop(capture, None)
                if (record is None or record.runtime_id != runtime_id
                        or record.runtime_generation != self._generation
                        or record.foreground != foreground
                        or record.control_version != version):
                    return None
                age = self._trusted_now() - record.captured_at
                if not 0 <= age < self._max_age:
                    return None
            sequence = self._sequence + 1
            observation = Observation(
                f"{self._generation}:{sequence}:{secrets.token_hex(16)}",
                self._generation, sequence,
                record.captured_at if record is not None else self._trusted_now(),
                record.foreground if record is not None else foreground,
                record.control_version if record is not None else version)
            if record is None:
                result = observation  # Existing metadata-only headless path.
            else:
                from safety.provenance import ScreenObservationAdapter
                result = ScreenObservationAdapter.ingest(observation, record.payload)
            self._captures.clear()
            self._sequence = sequence
            self._current = observation
            self._batch_aborted = False
            started_at = self._trusted_now()
            self._batch = BatchContext(
                secrets.token_hex(16), self._generation,
                self._current.observation_id, self._max_actions,
                started_at, started_at + self._max_duration)
            return result

    @property
    def batch_id(self) -> str | None:
        batch = self._batch
        return batch.batch_id if batch is not None else None

    def cancel_batch(self, batch_id: str) -> bool:
        # Do not wait for the dispatch lock: perform() may be in flight.
        with self._core.dispatch_lock:
            batch = self._batch
            if (batch is None or type(batch_id) is not str
                    or batch.batch_id != batch_id):
                return False
            if batch.terminal is BATCH_CANCELLED:
                return True
            if batch.terminal is not None:
                return False
            batch.cancelled_flag = True
        batch.cancelled.set()  # Wake the worker only after dispatch_lock release.
        if self._active_worker is not None:
            self._active_worker.stop()
        return True

    @property
    def worker_history(self) -> tuple[WorkerReport, ...]:
        with self._lock:
            return tuple(self._worker_history)

    @property
    def active_worker_pid(self) -> int | None:
        worker = self._active_worker
        return worker.pid if worker is not None else None

    def _batch_result(self, batch_id: str | None = None,
                      enforce_count: bool = True) -> Result | None:
        batch = self._batch
        current = self._current
        if (batch is None or current is None
                or batch.runtime_generation != self._generation
                or batch.observation_id != current.observation_id
                or (batch_id is not None and batch.batch_id != batch_id)):
            return STALE_OBSERVATION
        if batch.terminal is not None:
            return batch.terminal
        now = self._trusted_now()
        if now < batch.started_at or now >= batch.deadline:
            batch.terminal = BATCH_TIMEOUT
        elif batch.cancelled_flag:
            batch.terminal = BATCH_CANCELLED
        elif enforce_count and batch.action_index >= batch.max_actions:
            batch.terminal = BATCH_LIMIT_EXCEEDED
        return batch.terminal

    def _emergency_result(self) -> Result | None:
        if self._core.state is State.EMERGENCY_STOP:
            if self._batch is not None:
                self._batch.terminal = CERBERUS_STOPPED
            return CERBERUS_STOPPED
        return None

    def _worker_stop_result(self, runtime_id: str,
                            request: DispatchRequest,
                            enforce_count: bool = True) -> Result | None:
        emergency = self._emergency_result()
        if emergency is not None:
            return emergency
        if (self._runtime_invalidation.is_set()
                or not self._fresh(runtime_id, request.runtime_generation,
                                   request.observation_id)):
            return STALE_OBSERVATION
        foreground_result = self._foreground_result()
        if foreground_result is not None:
            return foreground_result
        self._core.watchdog()
        if self._core.state is State.EMERGENCY_STOP:
            return CERBERUS_STOPPED
        if self._core.state is not State.ARMED:
            return DENIED
        return self._batch_result(request.batch_id, enforce_count)

    def _fresh(self, runtime_id: str, generation: int,
               observation_id: str) -> bool:
        current = self._current
        if (current is None or not runtime_id or runtime_id != self._runtime_id
                or type(generation) is not int or generation != self._generation
                or type(observation_id) is not str or not observation_id
                or observation_id != current.observation_id
                or current.runtime_generation != generation):
            return False
        age = self._trusted_now() - current.created_at
        return 0 <= age < self._max_age

    @staticmethod
    def _lease_action_id(generation: int, observation_id: str,
                         action: ActionRequest, category: str) -> str | None:
        if type(category) is not str:
            return None
        try:
            _, action_content = canonicalize_action(action)
            payload = json.dumps(
                ["lease-action-v1", generation, observation_id, category,
                 action_content.hex()],
                separators=(",", ":"), allow_nan=False).encode("ascii")
        except (TypeError, ValueError, UnicodeError, OverflowError):
            return None
        return f"{generation}/{observation_id}/{hashlib.sha256(payload).hexdigest()}"

    def build_request(self, runtime_id: str, generation: int,
                      observation_id: str, action: ActionRequest,
                      policy_category: str = "synthetic") -> tuple[Result, DispatchRequest | None]:
        with self._lock:
            try:
                frozen_action, action_content = canonicalize_action(action)
            except (TypeError, ValueError, OverflowError):
                return DENIED, None
            emergency = self._emergency_result()
            if emergency is not None:
                return emergency, None
            if not self._fresh(runtime_id, generation, observation_id):
                return STALE_OBSERVATION, None
            foreground_result = self._foreground_result()
            if foreground_result is not None:
                return foreground_result, None
            batch_result = self._batch_result()
            if batch_result is not None:
                return batch_result, None
            lease_action_id = self._lease_action_id(
                generation, observation_id, frozen_action, policy_category)
            if lease_action_id is None:
                return DENIED, None
            lease = self._core.issue_lease(runtime_id, lease_action_id)
            if lease is None:
                return DENIED, None
            return AUTHORIZED, DispatchRequest(generation, observation_id,
                                                frozen_action, lease, policy_category,
                                                self._batch.batch_id, action_content)

    def submit(self, runtime_id: str, request: DispatchRequest) -> Result:
        """Reject legacy action-only calls before any Cerberus/backend mutation."""
        with self._lock:
            emergency = self._emergency_result()
            if emergency is not None:
                return emergency
            if type(request) is not DispatchRequest:
                return STALE_OBSERVATION
            try:
                frozen_action, action_content = canonicalize_action(request.action)
            except (TypeError, ValueError, OverflowError):
                return DENIED
            if type(request.action_content) is not bytes or action_content != request.action_content:
                return DENIED
            if not self._fresh(runtime_id, request.runtime_generation,
                               request.observation_id):
                return STALE_OBSERVATION
            foreground_result = self._foreground_result()
            if foreground_result is not None:
                return foreground_result
            if type(request.batch_id) is not str:
                return STALE_OBSERVATION
            batch_result = self._batch_result(request.batch_id)
            if batch_result is not None:
                return batch_result
            if type(request.lease) is not Lease:
                return DENIED
            lease_action_id = self._lease_action_id(
                request.runtime_generation, request.observation_id,
                frozen_action, request.policy_category)
            if lease_action_id is None:
                return DENIED
            if not self._core.consume_lease(request.lease, runtime_id,
                                            lease_action_id):
                return DENIED
            # G10 will expand policy classes. Only synthetic test actions are
            # eligible now; every other class remains fail-closed.
            if (request.policy_category != "synthetic"
                    or frozen_action.kind != "synthetic"):
                return DENIED
            # Recheck directly before dispatch. An intervening transition
            # aborts this observation's batch, even if focus returned to A.
            foreground_result = self._foreground_result()
            if foreground_result is not None:
                return foreground_result
            # This is the sole path to worker creation. Recheck after lease
            # and policy, immediately before the consequential action.
            emergency = self._emergency_result()
            if emergency is not None:
                return emergency
            batch_result = self._batch_result(request.batch_id)
            if batch_result is not None:
                return batch_result
            remaining = self._batch.deadline - self._trusted_now()
            effective_timeout = min(self._per_action_limit, remaining)
            if effective_timeout <= 0:
                self._batch.terminal = BATCH_TIMEOUT
                return BATCH_TIMEOUT
            backend_tag = (type(self._backend).__module__ + "."
                           + type(self._backend).__qualname__)
            child_start_key = secrets.token_bytes(32)
            worker = ActionWorker(self._backend, frozen_action, action_content,
                                  child_start_key, backend_tag)
            foreground = self._current.foreground
            binding = PermitBinding(
                runtime_id, request.runtime_generation,
                request.observation_id,
                (foreground.window_id, foreground.process_id,
                 foreground.process_birth, foreground.revision),
                 request.batch_id)
            authorization = AuthorizationRecord(
                self, binding, request.lease, request.policy_category,
                lease_action_id, self._current, self._batch,
                frozen_action, action_content, self._backend, backend_tag,
                worker, child_start_key, threading.get_ident(),
                self._generation,
                self._current.control_version, self._core._epoch)
            ticket = StartTicket(authorization)
            # This is the sole ticket-registration site. It is reached only
            # after submit consumed the broker lease and accepted policy.
            with self._core.dispatch_lock:
                if (self._core.state is not State.ARMED
                        or self._core._epoch != authorization.epoch
                        or self._core._runtime_id != runtime_id
                        or len(self._core._tickets) >= 1
                        or len(self._core._authorizations) >= 1
                        or self._batch.cancelled_flag
                        or self._batch.terminal is not None
                        or self._foreground_version != authorization.foreground_version):
                    return DENIED
                self._active_authorization = authorization
                self._active_action = frozen_action
                self._active_worker = worker
                self._core._authorizations[id(authorization)] = authorization
                self._core._tickets[id(ticket)] = ticket
            try:
                report = worker.run(
                    effective_timeout,
                    lambda: (reason.value if (reason := self._worker_stop_result(
                        runtime_id, request)) is not None else None),
                    self._core, ticket)
            finally:
                self._active_worker = None
                self._core.release_start_ticket(ticket)
                self._active_action = None
            self._worker_history.append(report)
            if report.pid is not None:
                self._batch.action_index += 1
            if not report.reaped:
                self._core.emergency_channel_failed()
                self._batch.terminal = WORKER_FAILED
                return WORKER_FAILED
            post_stop = self._worker_stop_result(
                runtime_id, request, enforce_count=False)
            if post_stop is not None:
                self._batch.terminal = post_stop
                return post_stop
            outcome = Result(report.outcome)
            if outcome not in (EXECUTED, DENIED) or self._core.state is not State.ARMED:
                self._batch.terminal = outcome
            return outcome


class ExecutorClient:
    """Request-only client: no backend and no input implementation."""

    def __init__(self, request: Callable[[ActionRequest], bool]):
        self._request = request

    def request(self, action: ActionRequest) -> bool:
        try:
            return self._request(action) is True
        except Exception:
            return False
