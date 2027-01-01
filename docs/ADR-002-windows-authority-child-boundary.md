# ADR-002: Windows Authority / Child Process Security Boundary

Status: **selected architecture; specification only**. This ADR does not implement
the boundary, change runtime behavior or gate wording, or approve any gate.

## Decision and threat model

The production START authority shall reside in a **minimal independent
Authority Process**. The normal broker is an untrusted request client. Arbitrary
Python execution in that broker is inside the adversary model. A secret, HMAC,
closure, private field, or module-local object made or held by that same process
cannot distinguish a canonical child launch from a broker-local forgery.

The present implementation does not meet this boundary: `InputGateway.submit()`
creates the authorization and child secret in the broker process, while
`_worker_entry()` accepts caller-supplied backend, key, and pipes. The current G08
self-minted-child regression demonstrates a `backend.perform()` call without
Cerberus `PENDING -> STARTED`. It remains a required failing regression until
the new boundary is implemented. The only acceptable production path is:

```text
Normal Broker (untrusted)
    | narrowly framed, authenticated action request IPC
    v
Authority Process (sole logical START authority)
    | private child-specific OS capability; owns child lifecycle
    v
Disposable Worker (fixed bootstrap; initially unable to act)
    | one vetted operation after Authority START and release
    v
Protected Backend (future, separately reviewed)
```

The required property is that `backend.perform()` on a protected production
backend cannot begin unless the independent Authority has completed atomic
START for the exact AuthorizationRecord, immutable DispatchRequest, backend,
child process identity, runtime/generation, lease/session, observation, batch,
and one-use permit. Broker-supplied serialized fields are never authority.

## Trusted computing base and exclusions

The **trusted computing base (TCB)** comprises the relevant Windows kernel and
process/handle security primitives; a minimal Authority launcher/bootstrap;
the Authority Process; Cerberus and its armed/disarmed state, emergency epoch,
watchdog, runtime/generation, leases, policy validation, AuthorizationRecords,
START permits, and one-use release state; immutable DispatchRequest
canonicalization; trusted capture metadata and foreground revision adapters;
the fixed worker launcher and bootstrap; and, when separately implemented and
reviewed, the target-bound protected backend. TCB code, its dependencies,
configuration, executable files, and privileged IPC endpoints must be
integrity-protected against the broker. The trusted adapters must authenticate
their source; broker-reported capture or foreground facts are requests, not
trusted metadata.

**Outside the TCB:** LLM/model output, MCP servers, plugins/connectors, web
content, retrieved documents, memory, UI pixels/OCR/DOM, routing logic, normal
orchestration, the normal broker process, and all normal broker request payloads.
They may request an action; they may not create or hold START authority. The
Authority must not import or run their code or deserialize executable objects.

If the broker and Authority run with equivalent unrestricted Windows access to
the backend, or the broker can inject into Authority or read/duplicate its
handles, separation is only organizational. A production protected backend
requires a proven OS access boundary: distinct suitable token/account and
object ACLs, restricted broker rights, protected executable/configuration, or
an equivalent reviewed mechanism. Same-user process separation alone does not
grant that property. Administrator/debug-privilege compromise and compromise
of the Authority TCB are outside this boundary and must be stated in deployment
evidence.

## Ownership and Windows process boundary

The Authority is the **sole owner** of Cerberus, armed/disarmed state, emergency
epoch, watchdog, runtime/generation, leases, AuthorizationRecords, START
permits, worker process identities, and one-use worker release authority. There
shall be no second broker-side Cerberus that can independently authorize START.
The broker holds only its request IPC endpoint. It cannot create a genuine
AuthorizationRecord or permit, transition `PENDING -> STARTED`, mint child
release authority, launch a protected-backend-capable worker, obtain/duplicate
the release handle, or directly authorize `backend.perform()`.

The Authority launches the allowlisted worker image itself with `CreateProcess`
or `CreateProcessAsUser` under the selected token/session. Use `STARTUPINFOEX`
and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with explicit inheritance of only the
child's required handles. The listed handles must be deliberately inheritable
for that launch; all other Authority handles remain non-inheritable. Because
Windows requires `bInheritHandles=TRUE` with the handle list, serialize handle
creation/launch and audit concurrent spawns for accidental inheritance. A
released child gets no broad process, job, pipe-server, or backend-administration
handles. `DuplicateHandle` into another process is Authority-only and narrowly
scoped; broker access to Authority/worker process handles with
`PROCESS_DUP_HANDLE`, `PROCESS_VM_WRITE`, `PROCESS_CREATE_THREAD`, or equivalent
injection rights must be denied and tested. Numeric handle values are not
capabilities outside the process whose handle table contains them.

The Authority retains the authoritative worker process HANDLE, restricted
rights to query/terminate it, its PID **and creation time**, the job HANDLE,
the private release endpoint, and any backend-enabling context. PID alone is
insufficient because it can be reused. Correlate the live process HANDLE,
creation identity, launch record, and channel endpoint; reject mismatches.
Use a per-worker Windows Job Object with kill-on-close where compatible. The
Authority must arrange job assignment before the child can execute backend
code, for example by a suspended launch followed by assignment and resume, or
by a proven creation-time job assignment. Job Objects provide cleanup, not
authorization; test inherited/nested-job constraints and kill-on-close behavior.

Use a restricted worker token where feasible, and select account, integrity
level, logon session, window station, and desktop deliberately. `CreateProcessAsUser`
is required if the worker must run under a different token. A worker's context
must not grant raw normal-desktop physical dispatch as an accidental fallback.
Backend-enabling handles or credentials, if needed, are held by Authority until
an exact child is authorized; access is never copied to the broker. A worker
not spawned and released by Authority must lack the OS authority/context to
invoke a protected production backend successfully. Direct Python calls to
`_worker_entry()` in the broker therefore have no protected backend available
or run against a permanently deny-only context. Python-level token comparison
alone cannot enforce this invariant.

## Channels and protocol

| Channel | Ownership and trust | Required behavior |
| --- | --- | --- |
| Broker -> Authority request | Authority owns a local Named Pipe server with an explicit DACL. Broker is an untrusted, authenticated client. Verify the client token and process identity; `GetNamedPipeClientProcessId` is supplemental, never sole authorization. | Length-bounded, versioned, type-tagged frames and canonical data-only decoding. No pickle or executable object reconstruction. Reject malformed, oversized, duplicate, stale, or replayed requests. Apply deadlines/rate limits. Disconnect cancels pending broker work according to policy; it never creates authority. No permit, release handle, or backend-enabling material returns to broker. |
| Authority -> exact Worker release/control | Authority creates a private one-use kernel channel/handle and gives only its child endpoint to the exact child via the handle list. The Authority retains the peer endpoint. It is not a broker-accessible named pipe or serialized bearer token. | Framed fixed protocol with launch identity, generation, immutable request digest/identity, and one release per child. Child waits without backend authority. Only successful atomic START enables Authority to send/signal release **after** unlock. Unexpected bytes, early/replayed release, timeout, or close fail closed. A copied payload on another channel has no authority. Channel possession is tied to OS handle ownership and the exact child launch record, not to secret text. |
| F12/emergency stop | Independent trusted listener/adapter sends a stop-only signal to Authority over a separately ACL-protected channel or OS event. Broker requests cannot impersonate trusted arming or policy changes. | Fixed bounded message; authenticate source, reject malformed/replayed control, and fail closed on listener/watchdog loss. Receipt advances emergency state promptly; notification and cleanup occur outside `dispatch_lock`. Channel disconnect triggers the specified disarm policy. |

Named Pipe names and DACLs are deployment details to be fixed and tested; do
not rely on the default DACL. Reject remote clients unless explicitly accepted
and separately secured. Access checks, client-token verification, and process
identity must be considered together; a PID reported by IPC is not proof. The
Authority never treats a request payload as proof of capture provenance,
foreground revision, lease ownership, or worker identity.

## Canonical authorization and worker lifecycle

1. The broker submits an immutable, data-only request over request IPC; its
   immutability in the broker conveys no authority.
2. Authority authenticates the client, parses bounded fields, and validates the
   request type and schema.
3. Authority canonicalizes a broker-owned immutable DispatchRequest; unsupported
   mutable/extensible input is rejected. Its exact execution content is fixed.
4. Authority performs policy and broker-owned lease/session checks against
   trusted capture metadata and foreground-control provenance.
5. Authority creates the sole AuthorizationRecord for that canonical request.
6. Authority creates a one-use `PENDING` permit bound by internal identity to
   the record, selected backend, runtime/generation, observation, and batch.
7. Authority creates a private child-specific Windows capability/channel; no
   broker-supplied key or pipe can substitute.
8. Authority spawns the exact disposable worker from a fixed allowlist, under
   the selected token, with explicit handle inheritance and job assignment.
9. Authority retains the process HANDLE and records PID plus creation identity.
10. Worker bootstraps in a wait state without permission or OS context to run
    a protected backend operation.
11. Worker latches its inherited endpoint/expected launch identity. Authority
    correlates its live process HANDLE, creation identity, and private endpoint.
12. Authority revalidates all mutable START facts: armed/watchdog/emergency
    state; cancellation; runtime, epoch, generation; exact record, request,
    backend, child, ticket and pending permit identities; lease/session;
    active batch, deadline, action count; trusted observation identity and
    capture-time freshness under broker-owned policy; trusted foreground
    identity and revision; and stale/replay/foreign binding rejection.
13. Authority atomically transitions the exact permit `PENDING -> STARTED` and
    consumes its ticket/record under its dispatch lock. **This is the unique
    logical action-start linearization point.** Only fixed-time trusted local
    checks and state transitions are allowed under that lock.
14. After releasing the lock, Authority releases/signals only that exact child
    over its private endpoint. If release fails, report failure and clean up;
    never transfer the permit to another child.
15. Worker accepts one valid release on its inherited endpoint and performs
    exactly one vetted operation using the immutable Authority-bound request.
16. Worker exits, including after backend failure.
17. Authority reaps the child, closes endpoints, and revokes/destroys residual
    capability and record state outside the emergency critical section.

The worker must fail closed if Authority dies, its release channel closes,
release is malformed or replayed, process identity is wrong, runtime/generation
changes before START, or F12/cancellation occurs before START. START authorizes
one logical operation; post-START F12 cannot retroactively undo a call already
in progress. Physical interruption after START requires backend-specific
evidence under ADR-001/G19.

## Crash, emergency, and revocation

| Event | Required result |
| --- | --- |
| Broker crash/disconnect | Authority remains alive, disarms or cancels broker-owned pending work per policy, revokes leases, and reaps children. Broker restart gets no old authority. |
| Authority crash | Private release channels close; waiting workers fail closed. Job kill-on-close terminates children where supported. Bootstrap/watchdog records loss and does not silently rearm. |
| Worker crash before START | Permit and release are revoked; Authority remains alive, reaps child, disarms as required by G05, and never reuses the ticket. |
| Worker crash after START or backend exception | Authority detects exit/exception, disarms, reaps, and records outcome. An action already started may have physical effects; report uncertainty rather than asserting rollback. |
| Watchdog loss, F12, disarm, cancellation before START | Constant-size epoch/state invalidation serializes with START; release is withheld, pending work is revoked lazily, and child is terminated/reaped. No registry traversal, object destruction, IPC, or waiter notification under `dispatch_lock`. |
| F12/disarm after START | Stop further STARTs immediately; best-effort cancel/terminate current child and use future backend cancellation where supported. Claim no retroactive physical cancellation. |
| Pipe disconnect, orphan or stuck child | Pre-START close/timeout denies action. Authority owns timeout, termination, wait/reap, and job cleanup; no worker remains independently authorized. |

Only the Authority may hold child lifecycle handles. It must not block on IPC,
wait, close a potentially expensive populated registry, call a backend, or
notify unbounded waiters while holding `dispatch_lock`.

## Acceptance evidence and negative tests

Before this design is considered implemented, exercise the actual Windows
process/handle boundary, not only fake Python pipes. Every unauthorized case
below must yield **zero protected-backend calls** and no surviving privileged
child:

| Attack or failure | Required rejection/evidence |
| --- | --- |
| Broker mints release, reconstructs serialized capability, or replays prior release | No privileged endpoint/handle; duplicate or stale release rejected. |
| Broker launches lookalike worker or calls `_worker_entry()` directly | Deny-only/no protected backend authority; no valid inherited endpoint. |
| Broker tries `DuplicateHandle`, process injection, or broad handle inheritance | Access denied; handle-table and child inherited-handle inventory prove no leakage. |
| Wrong PID, PID reuse, child outside Authority launcher, duplicate child | Live process HANDLE plus creation identity and channel/record binding reject. |
| Malformed broker IPC, malformed worker IPC, pipe ACL violation | Reject and close without authority or crash/impersonation. |
| Wrong runtime/generation, stale AuthorizationRecord, wrong DispatchRequest, wrong backend | START rejects; child receives no release. |
| F12 before START or during worker startup, watchdog loss, cancellation | START loses the serialization race or is invalidated; zero protected calls. |
| Authority crash before START, broker crash, worker crash, orphan worker | Waiting child cannot act; Authority or job reaps; no surviving authority. |
| Authority crash after START, backend exception, stuck child, Job Object cleanup | Prove containment/reaping and honest outcome reporting; any already-started effect is separately observed, never described as undone. |

Also verify genuine canonical success performs exactly one backend operation;
replay, wrong child/action/backend, and duplicate worker never perform a
second. Record ACLs, tokens, inherited handles, process creation identities,
job membership, release ordering, and `PENDING -> STARTED` ordering. Keep the
current red self-mint G08 regression intact and rerun it against the migrated
architecture.

## Effect on acceptance gates

| Gate | Effect of this design |
| --- | --- |
| G04 | Emergency epoch invalidation remains bounded and local to Authority; IPC and child cleanup follow unlock. Fresh manual/physical F12 evidence remains required before approval. |
| G05 | Independent Authority can survive child/runtime crashes and own reaping. Prove it with real process-lifecycle tests; deny-only tests do not prove future backend crash behavior. |
| G06 | Freshness limit and trusted capture time move to Authority-owned policy/state; revalidate at START. A real backend remains necessary for literal physical-input evidence. |
| G07 | Trusted reported foreground revision and identity move to Authority and are revalidated at START. An unobserved OS focus change and final physical delivery remain unproved without a trusted tracker and target-bound backend. |
| G08 | Authority alone creates authorization, permit, child capability, and atomic START. Process/handle evidence must close the current self-mint route. Physical execution/cancellation claims still need backend-specific evidence. |
| G09 | UI/model/MCP/broker data stays untrusted across IPC; reconstruction cannot create policy, lease, START, or capture provenance. |
| G19 | Remains a separate later physical target-bound dispatch gate under ADR-001; process isolation alone does not prove OS target delivery. |

This ADR does not weaken the literal `GATES.md` wording or turn logical tests
into physical evidence. `DenyBackend` remains the production default. Raw
`SendInput` on the user's normal interactive desktop remains prohibited.

## Migration and decision checkpoints

1. **Phase 1:** Record ADR-002 only. No runtime change.
2. **Phase 2:** Build a deny-only two-process prototype: normal broker request
   client -> independent Authority -> Authority-created disposable child. No
   physical backend. Prove that direct broker-launched children cannot act.
3. **Phase 3:** Prove actual Windows token, process identity, ACL, explicit
   handle inheritance, duplication denial, IPC, job, and crash invariants.
   Resolve deployment account/session/desktop and protected-backend access
   feasibility before claiming a security boundary.
4. **Phase 4:** Move Cerberus and all START state into Authority; remove
   broker-side ticket/permit/child-release authority and preserve bounded G04.
5. **Phase 5:** Rerun the unchanged G08 self-mint regression against the new
   boundary and add real-process negative tests above.
6. **Phase 6:** Fresh adversarial G04-G09 review of current source and evidence.
7. **Phase 7:** Fresh G04 manual/physical F12 evidence where the literal gate
   requires it.
8. **Phase 8:** Consider gate approvals only after each gate's literal
   requirements and independent evidence are satisfied. G19 remains later.

The **next implementation task** is Phase 2: define the narrow request and
release protocols, launch a separate deny-only Authority under a tested Windows
process identity, and have it spawn one disposable deny-only child with an
explicit handle list and private one-use release endpoint. Do not move a
physical backend or claim gate completion in that prototype.

## Windows platform basis

- [Process creation and extended startup attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [Handle inheritance](https://learn.microsoft.com/en-us/windows/win32/sysinfo/handle-inheritance) and [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) and [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
- [Named Pipe security and access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) and [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)
- [Restricted tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens) and [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
