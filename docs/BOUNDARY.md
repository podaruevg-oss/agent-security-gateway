# Cerberus boundary for V2

Physical input architecture decision: see
[`ADR-001-physical-dispatch-boundary.md`](ADR-001-physical-dispatch-boundary.md).
Raw `SendInput` on the user's normal interactive desktop is prohibited as a
production dispatch backend. The current production default remains
`DenyBackend`; no physical input backend has been accepted.

Architecture: Codex/private desktop → request client → Cerberus broker on the
interactive desktop → future physical input backend. The request client has no
physical mouse or keyboard backend. The broker is the sole intended owner of
that future backend and currently uses `DenyBackend` only. A lease never leaves
the broker; it is one-use, short-lived, and revoked on DISARM or restart.

The emergency listener is a separate child process of the broker. It observes
F12 with `WH_KEYBOARD_LL`, has its own message loop, and sends only heartbeat
or EMERGENCY_STOP messages through a private pipe. Broker monitoring of process
liveness and heartbeat failure revokes authorization. Restarting either process
never arms the system. The live hook must be checked with the manual F12 test;
headless tests cannot prove delivery of a physical key event. Windows can
silently remove a timed-out low-level hook, so process heartbeat alone is not
proof that the hook remains installed.

**Unproven OS boundary:** The future runtime/executor must be confined to a
private desktop or another verified OS-isolated environment without direct
interactive-desktop `SendInput` capability. Code-level module boundaries do
not restrict an arbitrary same-user process. Before G14 adapter acceptance or
G17 live benchmark, a separate end-to-end negative test must show that direct
`SendInput` from that actual runtime environment cannot affect the interactive
desktop, while authorized requests can reach only the broker. This is not
claimed as proven by G04.
