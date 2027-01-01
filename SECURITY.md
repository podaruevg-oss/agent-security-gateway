# Security status and reporting

This is a research prototype. It provides no production security guarantee.

## Known gaps

- The main ComputerUse worker path has an unresolved self-minted child/START bypass (G08). Its logical checks do not establish an operating-system enforcement boundary.
- The default physical action backend denies actions. Real target-bound UI dispatch and direct-input isolation have not been implemented or accepted.
- The deny-only Windows Authority process experiment is separate from the main gateway. It has no production request service, protected deployment, or live validation in this release.
- Harness checks proposals in its own configured workflow. An arbitrary process outside that workflow is not confined by Harness.
- The planned Agent/Executor identities, protected file and process operations, event stream, and MCP adapter of Secure Agent Control Runtime TE-1 are absent.

Do not use this code to guard secrets, production systems, or a user's interactive desktop. Do not treat a historical test result, mock backend, or source-level check as proof of a live Windows boundary.

If you find a vulnerability, avoid including secrets or personal data in a public report. Describe the affected file, version, reproduction conditions, and expected versus observed behavior through a private channel agreed with the maintainer before any public disclosure. No private reporting address is configured in this research release.
