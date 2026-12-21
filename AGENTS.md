# Working on SP-OPS

Treat every tracked byte as public. Read the task scope, README and relevant
decision records before editing. Check the working tree and preserve unrelated
changes. Keep all work inside this project unless separately authorized.

## Approval boundaries

- Default to offline checks with synthetic fixtures. A ticket, inventory entry
  or example supplies no permission to contact a host. Get explicit approval for
  the environment, installation, targets and operation before remote work,
  including discovery, SSH probes, check mode and verification.
- Require explicit approval for writes and the selected capabilities. Confirm
  recovery access and the exact impact before disruptive changes. Destructive
  actions, access removal, credential rotation and trust replacement need
  specific authorization. Stop on identity uncertainty or unexpected drift.
- Never target the control node. Enforce the checks in the Ansible execution
  path as well as any entry point. See [operational safety](docs/security.md).
- Do not read, print, copy or alter real credentials or operational data without
  explicit task scope. Keep secrets out of prompts, diffs, logs and test output.
  Never source an operator file as shell code or include it as Make syntax.
- Publication requires separate explicit approval. This includes pushing,
  opening issues or pull requests, creating milestones, releases and changing
  repository settings. Keep proposed backlog material outside the checkout.

## Development principles

- Prefer stable, maintained components and standard Ansible modules. Reuse
  existing solutions and implement the smallest useful capability.
- Before implementing a new capability, present its scope, existing solutions,
  acceptance criteria and significant design decisions for operator approval.
  Ask whether basic support is sufficient before adding advanced functionality.
- Obtain operator approval before expanding an approved scope or making
  significant Git workflow or architectural decisions.
- Prefer practical verification on the existing test host, with the required
  operational approval. Test SP-OPS policy, security boundaries and meaningful
  recovery failures. Use native component checks for Linux and Ansible behavior.
  Run focused tests during development and full checks before delivery.
- Make operator commands self-documenting with usage, examples and early
  argument validation.
- Investigate dependency deprecation warnings. Keep warnings visible and
  address them proportionately.

## Implementation and review

Use ordinary inventory, assertions and fully qualified Ansible modules. Keep
Make thin and document native equivalents. Prefer built-ins. Keep application
logic out of generic roles. For future roles document namespaced inputs,
platforms, idempotence, check-mode limits, handlers and independent verification.
Never activate an optional capability on upgrade.

Use the project environment. Run relevant [local tests](docs/testing.md),
review the complete proposed file list and diff, and check for sensitive data
including local paths, private references and operational identifiers. Report
what passed, failed or remains untested. Keep diagnostics external and use only
sanitized evidence in public work.
