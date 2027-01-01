# Agent Security Gateway

**Research prototype v0.1.0-alpha.** This source-only repository collects selected experiments from ComputerUse v2 and Harness. The components are separate. They do not form a deployed security gateway or the planned Secure Agent Control Runtime TE-1.

## Included experiments

| Area | What the source contains | Current limit |
| --- | --- | --- |
| `computeruse/safety/` | A synthetic action request, observation freshness checks, lease and batch state, and an emergency-stop state machine | The default backend denies actions. No real UI input backend or operating-system bypass barrier is accepted. |
| `computeruse/safety/authority_proto/` | A Windows-only, one-request, deny-only process boundary experiment | It records only `record-denial`. It is not connected to the main gateway and is not an installed trusted service. |
| `harness/` | A separate workflow for bounded code-change proposals, snapshots, evidence checks, and trusted application of accepted proposals | It governs its own workflow. It does not constrain arbitrary processes or operating-system actions. |

The safety state machine named `Cerberus` is part of the ComputerUse experiment. It is independent of the third-party-derived pet application. No pet source, assets, binary, or runtime dependency is included. A future event-viewing integration is an idea only.

## Security status

The self-minted child/START bypass tracked as G08 remains unresolved in the main ComputerUse path. The Windows Authority experiment does not repair that path. No deployed Agent/Executor identity separation, authenticated production service, protected physical input, general action policy, or end-to-end negative bypass test is provided. **Do not use this repository to protect real credentials, files, or desktops.** See [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repository layout

- `computeruse/`: selected Python source and synthetic tests; the Authority directory is an isolated research experiment.
- `harness/`: Python modules, JSON schemas, prompt templates, and selected tests.
- `docs/`: architecture, original design decisions with their unproven boundaries, and source provenance.
- `LICENSE`: Apache License 2.0 for the project-owned files in this curated release.

The source expects Python 3.13. The Windows Authority experiment requires Windows. External Codex and Claude command-line tools are optional Harness integrations and are **not bundled**. No interpreter, DLL, installer, archive, generated run, or model session is distributed.

## Verification

The release audit in [docs/RELEASE_AUDIT.md](docs/RELEASE_AUDIT.md) records checks performed for this exact source selection and their limits. Historical gate results from the source projects are not release test results. The intentionally failing G08 negative control must remain visible until the boundary is redesigned and independently verified.

## License

The project owner authorized publication of the project-owned material under Apache-2.0. See [LICENSE](LICENSE) and [docs/PROVENANCE.md](docs/PROVENANCE.md). The license does not apply to external CLI tools or to excluded upstream pet code.
