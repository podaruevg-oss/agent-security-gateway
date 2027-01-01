# Source provenance and third-party material

The owner states that the selected project work was made for personal tasks and is not owned by an employer. The owner authorized Apache-2.0 for the project-owned files in this curated release. This statement does not extend to independently licensed third-party software.

## Included sources

- `computeruse/safety/` and selected tests originate from the local ComputerUse v2 research tree.
- `computeruse/safety/authority_proto/` contains only the source-only deny-only Phase 2 experiment. Three local-development adjustments are recorded in [RELEASE_AUDIT.md](RELEASE_AUDIT.md).
- `harness/` contains selected source, schemas, prompts, examples, and tests from the local Harness tree.
- `docs/ADR-*` and `docs/BOUNDARY.md` preserve the project-owned architecture decisions; the release documentation states their current limits.

No third-party Python package source, Python interpreter, Windows runtime DLL, executable, archive, screenshot, saved model session, or pet application source is included. Codex CLI and Claude CLI are external optional programs; their licenses are not conveyed by this repository.

The excluded Phase 3 runtime candidate contained CPython files and third-party runtime libraries. CPython uses the [PSF license](https://docs.python.org/3.13/license.html); OpenSSL 3 uses [Apache-2.0](https://docs.openssl.org/3.5/man7/ossl-guide-introduction/); libffi has its [own permissive notice](https://raw.githubusercontent.com/libffi/libffi/master/LICENSE). [Microsoft places conditions on redistributing Visual C++ runtime files](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files). Those binaries and notices were not imported into this source-only release. Their future inclusion requires an exact binary provenance and redistribution review.

The excluded pet application was checked against active ComputerUse and Harness Python modules. No byte-identical Python file or matching three-line block of substantial length was found. The one direct path reference to the pet in Harness configuration was removed from the curated copy. This comparison is evidence for the selected files, not proof about every possible historical derivation. Any later contribution that copies third-party code or assets needs its own provenance and license review.

Apache-2.0 covers only files the owner has authority to license. If ownership or origin of an individual file is disputed, withhold that file from publication until resolved.
