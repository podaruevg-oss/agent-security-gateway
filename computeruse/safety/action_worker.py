"""One action per disposable process. No physical input implementation lives here."""

from dataclasses import dataclass
import hmac
import multiprocessing
import os
import secrets
import threading
import time
from typing import Callable

from safety.action_content import canonicalize_action, child_start_proof
from safety.supervisor import Cerberus, StartTicket


def _worker_entry(backend, action, action_content, start_key, backend_tag,
                  runtime_generation, sender, permit_receiver, stop, wall_deadline):
    """A child has no batch API and can make at most one backend call."""
    try:
        if (type(start_key) is not bytes or len(start_key) != 32
                or type(backend_tag) is not str
                or backend_tag != (type(backend).__module__ + "."
                                   + type(backend).__qualname__)):
            sender.send(("error", False))
            return
        _, actual_content = canonicalize_action(action)
        if actual_content != action_content:
            sender.send(("error", False))
            return
        while True:
            if stop.is_set() or time.monotonic() >= wall_deadline:
                sender.send(("stopped", False))
                return
            if permit_receiver.poll(min(0.01, max(0.0, wall_deadline - time.monotonic()))):
                message = permit_receiver.recv()
                if (not isinstance(message, tuple) or len(message) != 2
                        or message[0] != "permit" or type(message[1]) is not str):
                    sender.send(("error", False))
                    return
                token = message[1]
                nonce = secrets.token_bytes(32)
                sender.send(("consume", token, nonce, os.getpid()))
                break
        # A delivered PENDING token is data only. The broker must atomically
        # consume it with Cerberus before it can send the one-shot start reply.
        while True:
            if stop.is_set() or time.monotonic() >= wall_deadline:
                sender.send(("stopped", False))
                return
            if permit_receiver.poll(min(0.01, max(0.0, wall_deadline - time.monotonic()))):
                reply = permit_receiver.recv()
                if (type(reply) is not tuple or len(reply) != 3
                        or reply[:2] != ("start", token)
                        or type(reply[2]) is not bytes
                        or not hmac.compare_digest(
                            reply[2], child_start_proof(
                                start_key, token, nonce, os.getpid(),
                                runtime_generation, action_content, backend_tag))):
                    sender.send(("error", False))
                    return
                break
        if stop.is_set() or time.monotonic() >= wall_deadline:
            sender.send(("stopped", False))
            return
        _, actual_content = canonicalize_action(action)
        if actual_content != action_content:
            sender.send(("error", False))
            return
        result = backend.perform(action)
        sender.send(("result", result is True))
    except BaseException:
        try:
            sender.send(("error", False))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        permit_receiver.close()
        sender.close()


@dataclass(frozen=True)
class WorkerReport:
    outcome: str
    pid: int | None
    exitcode: int | None
    reaped: bool


class ActionWorker:
    """Gateway-owned process handle; every exit path terminates and joins it."""

    def __init__(self, backend, action, action_content=None,
                 start_key=None, backend_tag=None):
        self._backend = backend
        self._action = action
        self._action_content = action_content
        self._start_key = start_key
        self._backend_tag = backend_tag
        self._ctx = multiprocessing.get_context("spawn")
        self._stop = self._ctx.Event()
        self.pid: int | None = None
        self._used = False

    def stop(self):
        self._stop.set()

    def _before_permit(self):
        """No-op boundary that a deterministic headless test may pause."""

    def _before_permit_commit(self):
        """Test barrier after preflight and before trusted atomic commit."""

    def _before_permit_consume(self):
        """Test barrier after delivery and before trusted atomic start."""

    def _before_atomic_start(self):
        """Test barrier after final preflight; cannot create authority."""

    def _before_child_launch(self):
        """Test barrier after ticket issuance and before child serialization."""

    def run(self, timeout: float, stop_reason: Callable[[], str | None],
            core: Cerberus, ticket: StartTicket) -> WorkerReport:
        if self._used:
            raise RuntimeError("disposable action worker cannot be reused")
        if type(core) is not Cerberus:
            raise TypeError("dispatch permit requires broker Cerberus")
        if type(ticket) is not StartTicket:
            raise TypeError("dispatch requires a broker-owned start ticket")
        if (ticket.authorization.action is not self._action
                or ticket.authorization.action_content is not self._action_content
                or ticket.authorization.backend is not self._backend
                or ticket.authorization.backend_tag is not self._backend_tag
                or ticket.authorization.worker is not self
                or ticket.authorization.child_start_key is not self._start_key
                or ticket.authorization.owner_thread != threading.get_ident()):
            raise TypeError("worker action/backend does not match broker ticket")
        self._used = True
        wall_deadline = time.monotonic() + timeout
        receiver, sender = self._ctx.Pipe(duplex=False)
        permit_receiver, permit_sender = self._ctx.Pipe(duplex=False)
        process = self._ctx.Process(
            target=_worker_entry,
            args=(self._backend, self._action, self._action_content,
                  self._start_key, self._backend_tag,
                  ticket.authorization.runtime_generation,
                  sender, permit_receiver, self._stop, wall_deadline),
            name="Cerberus Disposable Action")
        outcome = "WORKER_FAILED"
        started = False
        received_result = False
        permit_token = None
        try:
            # The child rechecks its own deadline before the single perform().
            initial_stop = stop_reason()
            if initial_stop is not None:
                outcome = initial_stop
            elif timeout <= 0:
                outcome = "ACTION_TIMEOUT"
            else:
                self._before_child_launch()
                process.start()
                started = True
                self.pid = process.pid
                sender.close()
                permit_receiver.close()
                self._before_permit()
                permit_stop, permit_token = core.grant_action_permit(
                    ticket, stop_reason,
                    self._before_permit_commit, wall_deadline)
                if permit_stop is not None:
                    outcome = permit_stop
                    self.stop()
                else:
                    permit_sender.send(("permit", permit_token))
                while True:
                    if permit_stop is not None:
                        break
                    reason = stop_reason()
                    if reason is not None:
                        outcome = reason
                        self.stop()
                        break
                    if time.monotonic() >= wall_deadline:
                        outcome = "ACTION_TIMEOUT"
                        self.stop()
                        break
                    try:
                        ready = receiver.poll(min(0.01, max(0.0, wall_deadline - time.monotonic())))
                    except (EOFError, OSError):
                        ready = False
                    if ready:
                        try:
                            message = receiver.recv()
                        except (EOFError, OSError, ValueError):
                            outcome = "WORKER_FAILED"
                        else:
                            if (type(message) is tuple and len(message) == 4
                                    and message[0] == "consume"):
                                _, value, child_nonce, child_pid = message
                                if (value != permit_token or type(child_nonce) is not bytes
                                        or len(child_nonce) != 32
                                        or child_pid != self.pid):
                                    outcome = "WORKER_FAILED"
                                    self.stop()
                                    break
                                # All UI/foreground checks stay outside the
                                # trusted control lock, then the supervisor
                                # alone decides whether PENDING becomes STARTED.
                                reason = stop_reason()
                                if reason is not None:
                                    outcome = reason
                                    self.stop()
                                    break
                                self._before_permit_consume()
                                reason = stop_reason()
                                if reason is not None:
                                    outcome = reason
                                    self.stop()
                                    break
                                if time.monotonic() >= wall_deadline:
                                    outcome = "ACTION_TIMEOUT"
                                    self.stop()
                                    break
                                self._before_atomic_start()
                                proof = core.consume_action_permit(
                                    permit_token, ticket, child_nonce, child_pid)
                                if type(proof) is not bytes:
                                    outcome = stop_reason() or "DENIED"
                                    self.stop()
                                    break
                                permit_sender.send(("start", permit_token, proof))
                                continue
                            if type(message) is not tuple or len(message) != 2:
                                outcome = "WORKER_FAILED"
                                break
                            kind, value = message
                            outcome = ("EXECUTED" if value else "DENIED") if kind == "result" else "WORKER_FAILED"
                            received_result = kind == "result"
                        break
                    if not process.is_alive():
                        outcome = "WORKER_FAILED"
                        break
        except (OSError, RuntimeError, ValueError, TypeError):
            outcome = "WORKER_FAILED"
        finally:
            core.release_action_permit(permit_token)
            core.release_start_ticket(ticket)
            sender.close()
            receiver.close()
            permit_sender.close()
            permit_receiver.close()
            if started:
                # After a reply, allow the one-shot child to exit normally.
                # On a stop condition, terminate without that grace period.
                process.join(timeout=0.25 if received_result else 0)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=0.5)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=0.5)
                reaped = not process.is_alive()
                exitcode = process.exitcode
                if received_result and exitcode != 0:
                    outcome = "WORKER_FAILED"
                if reaped:
                    process.close()
            else:
                reaped = True
                exitcode = None
        return WorkerReport(outcome if reaped else "WORKER_FAILED",
                            self.pid, exitcode, reaped)
