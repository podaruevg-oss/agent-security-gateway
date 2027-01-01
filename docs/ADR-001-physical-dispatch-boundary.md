# ADR-001: Target-bound physical dispatch boundary

Status: **architecture decision; no physical backend accepted or implemented**.

This ADR governs future physical input. It does not change `GATES.md`, approve a
gate, or turn headless evidence into physical-dispatch evidence. The current
production default remains `DenyBackend`.

## Decision and security property

The production broker must not dispatch raw `SendInput` on the user's normal
interactive desktop. `GetForegroundWindow` or a foreground snapshot followed by
authorization and `SendInput` cannot prove that Windows will deliver the input
to the same window: focus may change after the last comparison. Another
foreground comparison narrows that interval but does not close it. A private
desktop in the same interactive `WinSta0` also does not bind input to one window
on that desktop.

The primary production backend will use **target-bound operations**: Windows
UI Automation (UIA) patterns for supported elements, and specifically verified
application mechanisms addressed to a concrete target where justified. An
unsupported operation/target combination fails closed. There is no generic
normal-desktop `SendInput` fallback, including for mouse movement, drawing,
drag, keyboard shortcuts, or text fields without a supported target-bound
operation.

Raw keyboard/mouse input may be considered only in an explicitly authorized,
separately accepted isolated automation environment. A separate interactive
logon/RDP session or VM can prevent unrelated **host** windows from receiving
its input. It does not make raw input target-bound within that environment. Its
authorized destination is the environment, not an arbitrary window inside it.
If the required property is delivery only to one named window/process, raw
input remains unavailable even there unless every possible recipient is within
the explicitly authorized destination and this narrower claim is accepted in a
separate gate. A noninteractive window station cannot be used as an interactive
input destination; a separate account on the same desktop is not isolation.

This distinction preserves two independent claims:

1. **Logical authorization safety:** the broker rejects unauthorized or stale
   requests before a backend action is allowed to start.
2. **Physical dispatch safety:** a real backend can deliver an accepted action
   only to its authorized target or authorized isolated environment.

Neither claim proves the other. Mock/recording/DevBackend results establish no
physical dispatch property.

## Trusted target capability

The future `TargetCapability` is an opaque, one-use, broker-owned record, held
in the trusted control plane. It is not a caller-constructible dataclass or a
set of fields carried as authority in `ActionRequest`, observation data, or
model output. Its conceptual fields are:

- unpredictable capability ID and broker registry identity;
- backend class and authorized operation class(es), including argument scope;
- trusted process ID **and process creation identity**;
- trusted HWND/window identity and desktop/session identity where applicable;
- trusted UIA element/runtime identity, provider/root association, and supported
  pattern where applicable; UIA runtime ID alone is not sufficient identity;
- trusted capture/observation ID and capture-bound target identity;
- runtime ID, runtime generation, Cerberus epoch/emergency generation;
- batch ID, one-use action/permit identity, issue time and expiry;
- for isolated raw input only: the authorized session/VM/environment identity
  and the explicitly accepted scope of possible recipients.

These fields are requirements for a future design, not claims that they exist
today. The broker creates them from trusted local process/window/UIA discovery
and trusted capture state. It validates target liveness and association at the
last target-bound dispatch point; stale, recreated, foreign, malformed, expired,
unknown, or mismatched targets fail closed. A cached UIA element must be
re-resolved or rejected when its root/identity cannot be established. HWND/PID
reuse must not be accepted merely because numeric IDs match.

The capability is scoped to the smallest operation class supported by the
target. It cannot be renewed, widened, cloned, or issued by a worker. Transport
may carry an opaque reference only; deserialization never constructs authority
from serialized field values. Unknown versions and provenance fail closed.
Possession of an `ActionRequest`, target-shaped data, or an unconsumed permit is
insufficient to dispatch. A broker-side capability registry and the existing
trusted one-use permit lifecycle must both validate the same action, runtime,
observation, batch, target, and operation.

Screen pixels, OCR, DOM, documents, and other `UNTRUSTED_UI` payload may suggest
a target to the planner, but they cannot choose or mint the target capability.
The trusted broker resolves the proposed target against its own capture and
local OS identity state. `TrustedControlPlane` is a separate broker-local path;
UI content cannot select its provenance or change broker control state.

## Future dispatch contract

Conceptually, the broker dispatches
`TargetBoundInputBackend.perform(action, trusted_target_capability)` after the
canonical `capture -> observation -> batch -> policy/lease -> permit -> START`
path. The current `InputBackend.perform(ActionRequest)` is an insertion point,
not a sufficient production authorization contract. The backend must check
capability authenticity, backend type, operation class, target identity and
expiry against broker-owned state. It must not trust corresponding fields in
the action or UI payload. Validation failure or unsupported UIA pattern must
return a denial; it must never select a generic `SendInput` fallback.

The future backend classes are:

- `DenyBackend`: current safe production default; always refuses physical input.
- `TargetBoundInputBackend`: UIA operations and narrowly allowlisted,
  application-specific HWND/process addressed operations. Provider calls run
  outside the Cerberus dispatch lock in a disposable, bounded worker.
- `IsolatedRawInputBackend`: separate backend with a trusted environment
  capability and separate physical evidence. It is never selectable merely
  because a target-bound operation is unsupported, and never runs on the
  normal interactive desktop.

The trusted action-start decision must revalidate capture-time freshness,
capture-bound identity, current trusted foreground/control version, runtime,
epoch, batch state/count/deadline, cancellation and permit state immediately
before `PENDING -> STARTED`. That transition is the logical action-start
linearization point. For target-bound dispatch, the backend must additionally
validate the actual target at its own physical boundary. No global foreground
snapshot can substitute for addressable dispatch. A START decision does not
retroactively undo an action already delivered before a stop condition.

## Acceptance model and current gate wording

`GATES.md` is the sole canonical acceptance ledger. This ADR does **not** edit
it. The existing gate text remains literal. The recommended future ledger
change is to add **G19: PHYSICAL_DISPATCH_BOUNDARY** after G18, with separate
backend-specific evidence. Keep every existing stronger requirement. G19 must
be a prerequisite for enabling a real input backend and for claiming physical
coverage of G06-G08. Passing a headless G06/G07/G08 CHECK is partial logical
evidence, not proof of the physical clauses in their present wording. If a
future ledger wants to accept logical gates independently, it must explicitly
split the criteria while retaining the original physical requirement as a
higher-level gate; it may not silently relabel current G06-G08 as logical-only.

Current gate mapping, based on the literal G04-G18 definitions:

| Gate | Current claim and evidence boundary |
| --- | --- |
| G04 | Separate broker/listener, F12 dispatch, deny gateway and revocation. Headless control-plane evidence is possible; the ledger also requires a fresh physical F12 observation before approval. It does not certify physical target dispatch. |
| G05 | Child crash leaves supervisor alive and DISARMED. Logical/process-isolation evidence is possible without a real backend; future backend crash containment needs its own evidence. |
| G06 | `STALE_OBSERVATION` before **any input**. Trusted capture freshness can be tested logically, but real input exclusion is not yet demonstrated. Freshness must also be revalidated at START. |
| G07 | Foreground change aborts before the next **consequential input** and requires re-observation. Synthetic capture/foreground binding is only logical evidence; actual target delivery needs a real target-bound backend. Current foreground versioning must also be valid at START. |
| G08 | Action count, duration and prompt cancellation of **execution**. Mock worker evidence does not establish physical dispatch/cleanup. Batch deadline and cancellation must hold at START; the physical backend needs separate in-flight evidence. |
| G09 | Explicitly concerns **synthetic** untrusted screen instructions. Provenance/control separation can be assessed logically before a real backend; the future capability API must preserve it. |
| G10-G13 | Authorization classes, cleanup, re-observation and independent verification remain separate future requirements. This ADR implements none of them. |
| G14 | MCP adapter lifecycle. Its existing notes also require OS isolation against direct runtime `SendInput`; adapter acceptance is not a substitute for physical target evidence. |
| G15-G16 | Restart disarm and live F12/held-input cleanup require their own future runtime/live evidence. |
| G17 | Isolated Paint end-to-end benchmark. It cannot certify per-window delivery of raw input by itself. |
| G18 | Frozen prototype snapshot integrity only; no production dispatch evidence. |

The future G19 acceptance criterion should state: **a production backend may
deliver a newly authorized operation only to its broker-authorized concrete
target, or, for a separately approved isolated raw backend, only inside its
broker-authorized isolated environment; unsupported or unverifiable dispatch
fails closed.** The two alternatives need separate evidence records and must
not be conflated. The target-bound branch must test target A authorized while
unrelated B is foreground, stale/recreated UIA elements, PID/process-birth
mismatch, absent pattern, HWND reuse, and UIPI/elevation refusal. B must remain
unchanged whether A is acted on or the operation is denied. The isolated branch
must test environment identity, session/VM loss revocation, direct raw-input
attempts against the user's console, and that unrelated host windows cannot
receive input. It must explicitly state that windows **inside** the environment
are not individually protected by `SendInput`. Both branches require a
disposable-worker timeout, cancellation, F12, no-orphan and no-bypass review.

G03 currently accepts only the active physical console `WinSta0\Default`.
An isolated raw backend would require a separately reviewed session/topology
contract and new evidence for G01-G03; existing evidence cannot be carried to
the new environment by assumption. The physical F12 test required for G04
should occur after the control-plane remediation and relevant gate-definition
decision, before any G04 approval. The later live G16 test must be repeated in
the actual selected physical-input environment.

## Open work unrelated to choosing a backend

The current implementation is not made approval-ready by this ADR. In
`supervisor.py`, emergency/disarm and batch revocation still traverse permit or
lease registries under `dispatch_lock`, so G04 promptness is not hard-bounded.
`consume_action_permit()` does not itself revalidate trusted capture freshness,
current foreground version, or batch deadline/count at START. The current
`ActionWorker.run()` public broker-local shape also needs a no-bypass review.
These are logical/control-plane remediation items for G04/G06/G07/G08, not
physical-backend evidence gaps. They must be fixed without weakening the gate
text. This ADR authorizes no implementation and no approval.

## Platform basis

- Microsoft documents `SendInput` as insertion into the keyboard/mouse input
  stream, with no target HWND parameter:
  <https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput>.
- UIA control patterns are element-addressed and provider-dependent:
  <https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-controlpatternsoverview>.
- `PostMessage` names an HWND but acknowledges queueing, not execution;
  messaging remains subject to UIPI:
  <https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-postmessagew>.
- Only an interactive window station receives user input, and each RDP session
  has its own interactive `WinSta0`:
  <https://learn.microsoft.com/en-us/windows/win32/winstation/window-stations>,
  <https://learn.microsoft.com/en-us/windows/win32/termserv/terminal-services-sessions>.
