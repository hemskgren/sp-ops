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
