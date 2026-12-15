# Contributing

Keep changes focused and written in English. Describe the operator need,
scope, compatibility impact and evidence. Use synthetic examples throughout.
Update the guide and change log when behavior changes. Record architectural
decisions with context, alternatives and consequences.

Start with [local setup](docs/getting-started.md). Run applicable
[checks](docs/testing.md), review added files and the diff, and disclose any
untested behavior. Include recovery instructions for changes that affect access.
Follow [SECURITY.md](SECURITY.md) for sensitive reports.

Track work in GitHub Issues and Milestones. Open a pull request from a
short-lived branch or a fork, link the relevant issue and include sanitized
test evidence. Changes to `main` require passing `local-checks` and
`secret-scan` checks and resolved conversations. The maintainer reviews
dependency changes before squash-merging them.

The GitHub runner checks the control toolchain and synthetic inventories.
Record managed-host qualification separately with evidence from an approved
target.
