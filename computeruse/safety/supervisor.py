"""Cerberus decisions. Instantiate only inside the independent broker process.

No operating-system input API is imported here. A future physical backend must
run inside that same broker process and never be exposed to the request client.
"""

from dataclasses import dataclass
from enum import Enum
import math
import secrets
import threading
import time
from typing import Callable

from safety.action_content import child_start_proof


class State(str, Enum):
    DISARMED = "DISARMED"
    ARMED = "ARMED"
    EMERGENCY_STOP = "EMERGENCY_STOP"
    FAULT = "FAULT"


@dataclass(frozen=True)
class Lease:
    token: str
    epoch: str
    runtime_id: str
    action_id: str
    expires_at: float


class PermitState(str, Enum):
    PENDING = "PENDING"
    STARTED = "STARTED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class PermitBinding:
    """Facts supplied by the trusted gateway while its observation lock is held."""

    runtime_id: str
    runtime_generation: int
    observation_id: str
    foreground: tuple[int, int, int, int]
    batch_id: str


@dataclass(frozen=True, slots=True, eq=False)
class AuthorizationRecord:
    """One canonical submit decision, owned by the broker until START or release."""

    gateway: object
    binding: PermitBinding
    lease: Lease
    policy_category: str
    lease_action_id: str
    observation: object
    batch: object
    action: object
    action_content: bytes
    backend: object
    backend_tag: str
    worker: object
    child_start_key: bytes
    owner_thread: int
    runtime_generation: int
    foreground_version: int
    epoch: str


@dataclass(frozen=True, slots=True, eq=False)
class StartTicket:
    """Opaque one-use reference to a broker-owned canonical authorization."""

    authorization: AuthorizationRecord


@dataclass
class _ActionPermit:
    token: str
    epoch: str
    authorization: AuthorizationRecord
    ticket: StartTicket
    state: PermitState = PermitState.PENDING


class Cerberus:
    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 heartbeat_timeout: float = 2.0, emergency_timeout: float = 0.5,
                 arm_ttl: float = 300.0, lease_ttl: float = 0.1):
        if any(type(value) not in (int, float) or not math.isfinite(value)
               or value <= 0 for value in (
                   heartbeat_timeout, emergency_timeout, arm_ttl, lease_ttl)):
            raise ValueError("timeouts must be positive")
        self._clock = clock
        # Serializes stop transitions with issuance of a worker dispatch permit.
        self.dispatch_lock = threading.RLock()
        self.heartbeat_timeout = heartbeat_timeout
        self.emergency_timeout = emergency_timeout
        self.arm_ttl = arm_ttl
        self.lease_ttl = lease_ttl
        self.state = State.DISARMED
        self._epoch = secrets.token_hex(16)
        self._epoch_seed = self._epoch
        self._epoch_number = 0
        self._runtime_id: str | None = None
        self._heartbeat_at: float | None = None
        self._emergency_at: float | None = None
        self._armed_at: float | None = None
        self._pending: dict[str, Lease] = {}
        self._action_permits: dict[str, _ActionPermit] = {}
        self._tickets: dict[int, StartTicket] = {}
        self._authorizations: dict[int, AuthorizationRecord] = {}
        self._gateway_owner = None

    def _trusted_now(self) -> float:
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError("trusted clock returned an invalid value")
        return float(now)

    def bind_gateway(self, gateway: object) -> None:
        with self.dispatch_lock:
            if self._gateway_owner is not None:
                raise RuntimeError("Cerberus already has a gateway")
            self._gateway_owner = gateway

    @staticmethod
    def _valid_permit_binding(binding: object) -> bool:
        return (type(binding) is PermitBinding
                and type(binding.runtime_id) is str and bool(binding.runtime_id)
                and type(binding.runtime_generation) is int
                and binding.runtime_generation >= 1
                and type(binding.observation_id) is str and bool(binding.observation_id)
                and type(binding.batch_id) is str and bool(binding.batch_id)
                and type(binding.foreground) is tuple
                and len(binding.foreground) == 4
                and all(type(part) is int and part >= (0 if index == 3 else 1)
                        for index, part in enumerate(binding.foreground)))

    def _revoke(self) -> None:
        # Old entries stay referenced until their ordinary owner releases
        # them. No populated registry is destroyed or traversed under this lock.
        self._epoch_number += 1
        self._epoch = f"{self._epoch_seed}:{self._epoch_number}"
        self._armed_at = None

    def disarm(self) -> None:
        with self.dispatch_lock:
            self._revoke()
            if self.state == State.ARMED:
                self.state = State.DISARMED

    def runtime_started(self, runtime_id: str) -> None:
        runtime_id = runtime_id if type(runtime_id) is str and runtime_id else ""
        now = self._trusted_now() if runtime_id else None
        with self.dispatch_lock:
            self.disarm()
            self._runtime_id = runtime_id or None
            self._heartbeat_at = now

    def heartbeat(self, runtime_id: str) -> bool:
        runtime_id = runtime_id if type(runtime_id) is str else ""
        now = self._trusted_now()
        with self.dispatch_lock:
            self._watchdog_at(now)
            if not runtime_id or runtime_id != self._runtime_id:
                self.disarm()
                return False
            self._heartbeat_at = now
            return True

    def runtime_crashed(self) -> None:
        with self.dispatch_lock:
            self.disarm()
            self._runtime_id = None
            self._heartbeat_at = None

    def emergency_channel_heartbeat(self) -> None:
        """To be called only by a separately verified local listener adapter."""
        now = self._trusted_now()
        with self.dispatch_lock:
            self._emergency_at = now

    def emergency_channel_failed(self) -> None:
        with self.dispatch_lock:
            self._revoke()
            self._emergency_at = None
            self.state = State.DISARMED

    def emergency_stop(self) -> None:
        with self.dispatch_lock:
            self._revoke()
            self.state = State.EMERGENCY_STOP

    def watchdog(self) -> None:
        now = self._trusted_now()
        with self.dispatch_lock:
            self._watchdog_at(now)

    def _watchdog_at(self, now: float) -> None:
        """Trusted scalar state only; caller holds dispatch_lock."""
        if self._runtime_id is not None and (
            self._heartbeat_at is None or now < self._heartbeat_at
            or now - self._heartbeat_at > self.heartbeat_timeout
        ):
            self.runtime_crashed()
        if self._emergency_at is not None and (
            now < self._emergency_at or now - self._emergency_at > self.emergency_timeout
        ):
            self.emergency_channel_failed()
        if self.state == State.ARMED and self._emergency_at is None:
            self.emergency_channel_failed()
        if self.state == State.ARMED and (
            self._armed_at is None or now < self._armed_at
            or now - self._armed_at > self.arm_ttl
        ):
            self.disarm()

    def arm_local(self) -> bool:
        """No remote interface calls this method; local arming is future work."""
        now = self._trusted_now()
        with self.dispatch_lock:
            self._watchdog_at(now)
            if (self.state != State.DISARMED or self._runtime_id is None
                    or self._heartbeat_at is None or self._emergency_at is None
                    or now < self._emergency_at
                    or now - self._emergency_at > self.emergency_timeout):
                return False
            self._armed_at = now
            self.state = State.ARMED
            return True

    def _eligible(self, runtime_id: str, now: float) -> bool:
        self._watchdog_at(now)
        return (self.state == State.ARMED and self._emergency_at is not None
                and type(runtime_id) is str and bool(runtime_id)
                and runtime_id == self._runtime_id)

    def issue_lease(self, runtime_id: str, action_id: str) -> Lease | None:
        if type(runtime_id) is not str or type(action_id) is not str or not action_id:
            return None
        if len(self._pending) >= 1024:
            self.reap_stale_leases()
        now = self._trusted_now()
        token = secrets.token_hex(32)
        with self.dispatch_lock:
            if (len(self._pending) >= 1024
                    or not self._eligible(runtime_id, now)):
                return None
            lease = Lease(token, self._epoch, runtime_id, action_id,
                          now + self.lease_ttl)
            self._pending[lease.token] = lease
            return lease

    def reap_stale_leases(self) -> None:
        """Optional bounded-lock cleanup; enumeration and destruction stay outside."""
        try:
            candidates = tuple(self._pending.items())
        except RuntimeError:
            return  # A concurrent insert changed the snapshot; retry next time.
        now = self._trusted_now()
        for token, candidate in candidates:
            retired = None
            with self.dispatch_lock:
                if (self._pending.get(token) is candidate
                        and (candidate.epoch != self._epoch
                             or now >= candidate.expires_at)):
                    retired = self._pending.pop(token)
            # Keep the removed object alive until after dispatch_lock release.
            del retired

    def consume_lease(self, lease: Lease | None, runtime_id: str, action_id: str) -> bool:
        if type(runtime_id) is not str or type(action_id) is not str:
            return False
        now = self._trusted_now()
        with self.dispatch_lock:
            if type(lease) is not Lease:
                return False
            # A lease is removed even when the decision fails, preventing replay.
            issued = self._pending.pop(lease.token, None)
            if issued is None or issued is not lease or not self._eligible(runtime_id, now):
                return False
            return (lease.epoch == self._epoch and lease.runtime_id == runtime_id
                    and lease.action_id == action_id and now < lease.expires_at)

    def grant_action_permit(self, ticket: StartTicket, stop_reason, before_commit=None,
                            wall_deadline=None) -> tuple[str | None, str | None]:
        """Issue a PENDING permit; delivery alone never starts an action."""
        if type(ticket) is not StartTicket:
            return "DENIED", None
        authorization = ticket.authorization
        if (type(authorization) is not AuthorizationRecord
                or not self._valid_permit_binding(authorization.binding)
                or authorization.gateway is not self._gateway_owner
                or self._tickets.get(id(ticket)) is not ticket
                or self._authorizations.get(id(authorization)) is not authorization):
            return "DENIED", None
        with self.dispatch_lock:
            candidate_epoch = self._epoch
            candidate_runtime = self._runtime_id
        reason = stop_reason()
        if reason is not None:
            return reason, None
        if before_commit is not None:
            before_commit()
        if wall_deadline is not None and time.monotonic() >= wall_deadline:
            return "ACTION_TIMEOUT", None
        now = self._trusted_now()
        token = secrets.token_hex(32)
        with self.dispatch_lock:
            self._watchdog_at(now)
            if self.state is State.EMERGENCY_STOP:
                return "CERBERUS_STOPPED", None
            if (self.state is not State.ARMED
                    or authorization.binding.runtime_id != self._runtime_id
                    or authorization.policy_category != "synthetic"
                    or authorization.lease.epoch != self._epoch
                    or authorization.lease.runtime_id != self._runtime_id
                    or authorization.lease.action_id != authorization.lease_action_id
                    or candidate_runtime != self._runtime_id
                    or candidate_epoch != self._epoch
                    or authorization.epoch != self._epoch
                    or self._tickets.get(id(ticket)) is not ticket
                    or self._authorizations.get(id(authorization)) is not authorization
                    or authorization.gateway._active_authorization is not authorization
                    or authorization.gateway._active_worker is not authorization.worker
                    or len(self._action_permits) >= 1):
                return "DENIED", None
            if authorization.gateway._runtime_invalidation.is_set():
                return "STALE_OBSERVATION", None
            if authorization.batch.cancelled_flag:
                return "BATCH_CANCELLED", None
            self._action_permits[token] = _ActionPermit(
                token, self._epoch, authorization, ticket)
            return None, token

    def consume_action_permit(self, token: str, ticket: StartTicket,
                              child_nonce: bytes | None = None,
                              child_pid: int | None = None) -> bytes | bool:
        """Atomic start point; caller has completed external preflight first."""
        if (type(token) is not str or type(ticket) is not StartTicket
                or type(child_nonce) is not bytes or len(child_nonce) != 32
                or type(child_pid) is not int or child_pid <= 0):
            return False
        authorization = ticket.authorization
        if type(authorization) is not AuthorizationRecord:
            return False
        try:
            proof = child_start_proof(
                authorization.child_start_key, token, child_nonce, child_pid,
                authorization.runtime_generation, authorization.action_content,
                authorization.backend_tag)
        except (ValueError, UnicodeError, OverflowError):
            return False
        now = self._trusted_now()  # Trusted clock, sampled outside dispatch_lock.
        # START never waits behind a competing stop transition after sampling
        # time. The production built-in clock is fixed-time and is refreshed
        # inside the lock; injectable clocks are never called there.
        if not self.dispatch_lock.acquire(blocking=False):
            return False
        try:
            if self._clock is time.monotonic:
                now = time.monotonic()
            self._watchdog_at(now)
            permit = self._action_permits.get(token)
            if (permit is None or permit.state is not PermitState.PENDING
                    or permit.token != token or permit.ticket is not ticket
                    or type(authorization) is not AuthorizationRecord
                    or permit.authorization is not authorization
                    or authorization.gateway is not self._gateway_owner
                    or self._tickets.get(id(ticket)) is not ticket
                    or self._authorizations.get(id(authorization)) is not authorization
                    or permit.epoch != self._epoch
                    or authorization.epoch != self._epoch
                    or authorization.binding.runtime_id != self._runtime_id
                    or authorization.policy_category != "synthetic"
                    or authorization.lease.epoch != self._epoch
                    or authorization.lease.runtime_id != self._runtime_id
                    or authorization.lease.action_id != authorization.lease_action_id
                    or self.state is not State.ARMED
                    or authorization.batch.cancelled_flag
                    or authorization.gateway._runtime_invalidation.is_set()):
                return False
            batch = authorization.batch
            observation = authorization.observation
            gateway = authorization.gateway
            binding = authorization.binding
            if (gateway._batch is not batch or gateway._current is not observation
                    or gateway._active_authorization is not authorization
                    or gateway._runtime_id != binding.runtime_id
                    or gateway._generation != authorization.runtime_generation
                    or gateway._backend is not authorization.backend
                    or authorization.worker._backend_tag is not authorization.backend_tag
                    or gateway._active_worker is not authorization.worker
                    or authorization.worker.pid != child_pid
                    or authorization.worker._start_key is not authorization.child_start_key
                    or threading.get_ident() != authorization.owner_thread
                    or gateway._active_action is not authorization.action
                    or authorization.worker._action_content is not authorization.action_content
                    or binding.runtime_generation != authorization.runtime_generation
                    or observation.runtime_generation != authorization.runtime_generation
                    or observation.observation_id != binding.observation_id
                    or batch.runtime_generation != authorization.runtime_generation
                    or batch.observation_id != binding.observation_id
                    or batch.batch_id != binding.batch_id
                    or batch.terminal is not None
                    or batch.cancelled_flag
                    or batch.action_index >= batch.max_actions
                    or now < batch.started_at or now >= batch.deadline
                    or now < observation.created_at
                    or now - observation.created_at >= gateway._max_age
                    or gateway._foreground_version != authorization.foreground_version
                    or observation.control_version != authorization.foreground_version
                    or gateway._foreground_control != observation.foreground
                    or (observation.foreground.window_id,
                        observation.foreground.process_id,
                        observation.foreground.process_birth,
                        observation.foreground.revision)
                       != binding.foreground):
                return False
            permit.state = PermitState.STARTED  # Action-start linearization point.
            self._tickets.pop(id(ticket))
            self._authorizations.pop(id(authorization))
            gateway._active_authorization = None
            return proof
        finally:
            self.dispatch_lock.release()

    def revoke_batch_permits(self, batch_id: str) -> None:
        """Cancellation event is the constant-time batch revocation marker."""
        return

    def release_action_permit(self, token: str | None) -> None:
        if type(token) is str:
            retired = None
            with self.dispatch_lock:
                retired = self._action_permits.pop(token, None)
            del retired

    def release_start_ticket(self, ticket: StartTicket) -> None:
        retired_ticket = retired_authorization = None
        with self.dispatch_lock:
            if type(ticket) is StartTicket:
                retired_ticket = self._tickets.pop(id(ticket), None)
                if retired_ticket is ticket:
                    authorization = ticket.authorization
                    retired_authorization = self._authorizations.pop(
                        id(authorization), None)
                    gateway = authorization.gateway
                    if gateway._active_authorization is authorization:
                        gateway._active_authorization = None
        del retired_ticket, retired_authorization
