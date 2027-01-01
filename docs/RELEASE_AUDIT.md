# Prepublication audit: v0.1.0-alpha

## Decision

This is a **source-only research prototype for owner review**, not a deployed security product or a certification of production security. The owner states that the selected work was made for personal tasks and is not owned by an employer. No third-party-derived pet code is included. The selected project-owned files are offered under Apache-2.0, subject to the owner's final file-by-file review.

## Selected material and exclusions

- Included: the synthetic ComputerUse safety path, the separate deny-only Windows Authority Phase 2 experiment, selected tests, Harness source/schemas/prompts/examples, architecture decisions, and new English release documentation.
- Excluded: the pet application and assets; Phase 3 installer, runtime candidates, release manifest and DLLs; historical snapshots, backups, logs, screenshots, ZIPs, saved model sessions, and local tool settings.
- The unvalidated Phase 3 Windows Authority source was excluded with its deployment material. This release must not be presented as an installable service.

## Source adjustments made only in this curated copy

1. `harness/harness/config.py`: replaced two machine-specific protected roots, including the pet checkout, with a project-local `_private` exclusion. This does not create an operating-system boundary.
2. `harness/harness/mini_gate.py`: uses the active Python interpreter rather than a developer-machine path.
3. `computeruse/safety/authority_proto/settings.py`: development checkout recognition uses the included deny-only config file instead of an omitted Phase 3 state artifact.
4. `computeruse/tests/verify_untrusted_ui.py`: a synthetic email-shaped value was replaced by a non-address label.
5. `harness/tests/test_claude_auditor.py`: three mock credential values were replaced with the explicit `TEST_ONLY_CREDENTIAL_VALUE` sentinel; the selected unit tests still pass.

The original source projects were not edited.

## Confidentiality results

The prepared tree was searched, including hidden files, for common private-key and token formats, email addresses, phone patterns, private network addresses, user-profile paths, project-machine paths and names, and employer references. No matching real credential or private identifier was found after the adjustments. A broad credential-assignment heuristic flags the explicit sentinel in `harness/tests/test_claude_auditor.py`; it is test data. All files in the tree are text/source; no binary, archive, saved run, model session, or screenshot is in the publication list. This pattern-based scan cannot prove the absence of arbitrary secrets or unrecognized encodings; the final public commit should be reviewed again after any changes.

## License and origin results

The selected Python source imports the Python standard library and local packages; a static import-root scan found no bundled third-party Python package. Harness can call externally installed Codex CLI or Claude CLI; neither executable is distributed here. No copied Python file or substantial three-line source block from the excluded pet application was detected in the active ComputerUse/Harness modules. No contrary third-party copyright marker was found in the selected code. The owner's origin statement remains necessary because source similarity scanning cannot prove authorship.

The full Apache-2.0 text is in `LICENSE`. It applies to project-owned files only. The excluded Python/Windows binary candidate requires a separate distribution-rights and notice review before any future packaging.

## Verification on the curated copy

| Check | Result | Meaning |
| --- | --- | --- |
| Python AST and JSON parse | 57 Python and 12 JSON files parsed; no syntax/JSON error | Static structure only. |
| Harness selected unit tests | 91 passed | Covers selected mocked and local workflow cases; no real CLI security guarantee. |
| ComputerUse synthetic G06, G07, G09 verifiers | Passed | Headless observation, foreground, and untrusted-content controls only. |
| ComputerUse G08 negative control | **Failed as expected** at the self-minted child/START assertion | The production gateway boundary is not secure against this bypass. |
| Windows Authority Phase 2 tests | 5 passed on Windows | The separate deny-only process experiment; not a deployed service or G08 repair. |
| Live physical input, protected service/ACL and TE-1 end-to-end tests | Not run and not claimed | Their mechanisms are absent or excluded from this release. |

No historical test outcome was used as evidence for this curated version.

## Claims requiring care

- Do not describe this release as a complete Secure Agent Control Runtime, operating-system sandbox, trusted service, or protected UI action gateway.
- `fail closed` describes specific deny defaults and checked synthetic paths, not protection against arbitrary same-user code.
- The Authority experiment demonstrates a deny-only local process path; it does not authenticate a production service or protect the main ComputerUse worker.
- A `SAFE` Harness result is scoped to its configured snapshot, tests and auditor workflow. It is not a general security certification.

The publishable file list is in [FILES_FOR_PUBLICATION.md](../FILES_FOR_PUBLICATION.md). At the time of the local prepublication audit, no GitHub push, release, or external upload had been made. The audited baseline was subsequently pushed to the private repository as commit `b4ddc7ce31ccb19f75d59bbdefd5aecce2249847` for review. The test results above refer to that curated baseline; subsequent documentation-only edits do not constitute a new test run.
