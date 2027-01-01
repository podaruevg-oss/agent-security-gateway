"""Canonical, broker-owned action values. No extensible objects cross dispatch."""

from dataclasses import dataclass
import hashlib
import hmac
import json
import math


@dataclass(frozen=True, slots=True)
class ActionRequest:
    action_id: str
    kind: str
    arguments: tuple = ()


def _copy_and_encode(value, depth: int, remaining: list[int]):
    remaining[0] -= 1
    if remaining[0] < 0 or depth > 32:
        raise ValueError("action argument limit exceeded")
    if value is None:
        return None, ["none"]
    if type(value) is bool:
        return value, ["bool", value]
    if type(value) is int:
        return value, ["int", str(value)]
    if type(value) is float and math.isfinite(value):
        return value, ["float", value.hex()]
    if type(value) is str:
        return value, ["str", value]
    if type(value) is bytes:
        return value, ["bytes", value.hex()]
    if type(value) is tuple:
        children = [_copy_and_encode(item, depth + 1, remaining)
                    for item in value]
        return tuple(item for item, _ in children), ["tuple", [part for _, part in children]]
    raise TypeError("action arguments must be exact immutable values")


def canonicalize_action(value: object) -> tuple[ActionRequest, bytes]:
    """Copy exact immutable values and encode type boundaries deterministically."""
    if (type(value) is not ActionRequest or type(value.action_id) is not str
            or not value.action_id or type(value.kind) is not str or not value.kind
            or type(value.arguments) is not tuple):
        raise TypeError("invalid action request")
    arguments, tagged = _copy_and_encode(value.arguments, 0, [4096])
    frozen = ActionRequest(value.action_id, value.kind, arguments)
    payload = json.dumps(
        ["action-v1", ["str", frozen.action_id], ["str", frozen.kind], tagged],
        ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(payload) > 65536:
        raise ValueError("action content too large")
    return frozen, payload


def child_start_proof(key: bytes, token: str, nonce: bytes, child_pid: int,
                      runtime_generation: int, action_content: bytes,
                      backend_tag: str) -> bytes:
    """Authenticate one child challenge; the key never appears in an IPC reply."""
    if (type(key) is not bytes or len(key) != 32
            or type(token) is not str or len(token) != 64
            or type(nonce) is not bytes or len(nonce) != 32
            or type(child_pid) is not int or child_pid <= 0
            or type(runtime_generation) is not int or runtime_generation < 1
            or type(action_content) is not bytes or type(backend_tag) is not str):
        raise ValueError("invalid child start context")
    parts = (b"cerberus-child-start-v1", token.encode("ascii"), nonce,
             str(child_pid).encode("ascii"), str(runtime_generation).encode("ascii"),
             hashlib.sha256(action_content).digest(), backend_tag.encode("utf-8"))
    message = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    return hmac.digest(key, message, "sha256")
