"""Bounded data-only framing and canonical deny-only actions."""

import hashlib
import json
import os
import struct
import time
from . import win32

MAX_FRAME = 4096


def canonical_action(value):
    if type(value) is not dict or set(value) != {"op", "args"}:
        raise ValueError("action schema")
    if value["op"] != "record-denial" or type(value["args"]) is not list:
        raise ValueError("unsupported action")
    if len(value["args"]) > 8 or any(type(v) not in (str, int, bool, type(None))
                                      for v in value["args"]):
        raise ValueError("arguments")
    if any(type(v) is str and len(v) > 128 for v in value["args"]):
        raise ValueError("argument length")
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    if len(encoded) > MAX_FRAME:
        raise ValueError("action length")
    return encoded


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value, max_frame=MAX_FRAME):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")
    if not data or len(data) > max_frame:
        raise ValueError("frame length")
    return struct.pack("!I", len(data)) + data


def write(fd, value, max_frame=MAX_FRAME):
    data = encode(value, max_frame)
    while data:
        used = os.write(fd, data)
        if used <= 0:
            raise EOFError("pipe closed")
        data = data[used:]


def read(fd, timeout=5.0, peer=None, max_frame=MAX_FRAME):
    deadline = time.monotonic() + timeout
    chunks = bytearray()
    length = None
    while True:
        if length is not None and len(chunks) == length + 4:
            try:
                def unique_pairs(pairs):
                    value = {}
                    for key, item in pairs:
                        if key in value:
                            raise ValueError("duplicate JSON key")
                        value[key] = item
                    return value
                return json.loads(chunks[4:].decode("ascii"),
                                  object_pairs_hook=unique_pairs)
            except (ValueError, UnicodeError) as exc:
                raise ValueError("malformed frame") from exc
        if time.monotonic() >= deadline:
            raise TimeoutError("frame timeout")
        count = win32.available(fd)
        if count < 0:
            raise EOFError(f"pipe disconnected ({-count})")
        if count == 0:
            if peer is not None and peer.poll() is not None:
                raise EOFError("peer exited")
            time.sleep(0.005)
            continue
        target = (4 if length is None else length + 4) - len(chunks)
        chunks.extend(os.read(fd, min(count, target)))
        if length is None and len(chunks) == 4:
            length = struct.unpack("!I", chunks)[0]
            if length == 0 or length > max_frame:
                raise ValueError("frame length")
