# Architecture and scope

## Implemented code families

```text
ComputerUse synthetic path:
request -> observation/lease/batch checks -> safety state -> disposable worker -> deny backend

Windows Authority experiment (separate):
broker request -> independent authority -> private child -> deny-only record

Harness code-change workflow (separate):
bounded source context -> read-only model proposal -> validation -> trusted apply -> attestation/audit
```

ComputerUse's default `DenyBackend` and unavailable foreground source prevent ordinary physical dispatch. The synthetic checks are useful research code, but an actor with ordinary same-user Windows access may act outside them. The production worker's G08 self-mint regression is unresolved.

The Windows Authority source tests a one-request process boundary with Windows handles, jobs, and a deny-only child. It is not imported by the main gateway. This release intentionally omits the unvalidated Phase 3 provisioning, protected runtime candidate, binaries, release manifest, and installation scripts. It therefore cannot be installed as a protected service from this repository.

Harness operates on code-change proposals and repository snapshots. It is not a general policy engine for file, process, network, or UI actions. Its optional CLI adapters invoke tools installed separately by the operator.

## Planned product, not implemented here

Secure Agent Control Runtime TE-1 proposes an Agent identity with limited rights, a separate Executor identity, a trusted service that both decides and executes, a typed action/policy contract, audit events, and direct-bypass negative tests for protected files and allowed programs. Those components are requirements, not features of v0.1.0-alpha. UI actions are outside the TE-1 scope recorded in the source specification.

The original design decisions [ADR-001](ADR-001-physical-dispatch-boundary.md) and [ADR-002](ADR-002-windows-authority-child-boundary.md) are included for context. Their future-tense requirements and explicit gaps must not be read as implemented behavior.

An optional read-only event viewer based on an external pet application is only a possible later integration. No such application's code or assets are included.
