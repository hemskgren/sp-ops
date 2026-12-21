# Testing and evidence

## Available local checks

| Make target | Native command | Scope |
| --- | --- | --- |
| `help` | Read the Makefile | Local command list |
| `setup` | `uv sync --locked` | Synchronize the project environment |
| `test` | `.venv/bin/python -m pytest -q` | Synthetic inventory, target guards, DNS caching and isolation, Git exclusions, update/replacement tests |
| `lint` | Commands below | Example inventories, collection manifest and validation play |
| `validate-ssh` | `SP_OPS_VALIDATE_SSH=1 sh playbooks/validate-local.sh` with the native selection variables | Local SSH pin and client policy validation |
| `preflight` | `SP_OPS_PREFLIGHT=1 sh playbooks/validate-local.sh` with the native selection variables | Read-only inspection of one approved host |
| `preflight-interactive` | Append `--ask-become-pass` to the native preflight command in a terminal | Read-only inspection with an Ansible sudo password prompt |
| `provision` | `sh playbooks/validate-local.sh provision` with explicit selection variables | Guarded individual role or enabled host baseline. Use `CHECK=1` or native `--check` for preview. |

Run the two lint commands from the checkout with the project tools on PATH.

```sh
.venv/bin/yamllint inventories/examples playbooks/*.yml playbooks/roles requirements.yml
PATH="$PWD/.venv/bin:$PATH" .venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml playbooks/*.yml playbooks/roles
```

The [inventory checks](getting-started.md) use `ansible-inventory --list`
to compare group membership and effective host variables with each fixture.
They make no host connections. Validator tests exercise the local play through
both entry points and use synthetic interface and DNS results for negative
cases. Git update tests use temporary repositories and configuration
directories. The native play uses Ansible Core's local RPC socket, so tests
need permission to create local Unix sockets on the controller.
SSH readiness tests use disposable keys, `ssh-keygen -F` and `ssh -G`
to check installation isolation, exact pin matching and the effective
baseline. When a disposable loopback OpenSSH service can start, tests use
the actual Ansible SSH connection plugin, a temporary ssh-agent and
disposable keys to check negotiation and authentication failures. The
production controller exclusion is exercised separately through Make and
the native launcher. Missing Python uses synthetic probe results. The
disposable SSH service simulates sudo responses to exercise Ansible's
passwordless and password-protected become handling, incorrect credentials,
and destination changes before escalation. A pseudo-terminal test exercises
the native Ansible prompt through Make and verifies secret input is hidden.
Checkout update and replacement tests compare the external trust state byte
for byte.

The base role tests route real Ansible modules through disposable SSH and
substitute a package backend in the temporary checkout. They verify check
mode, a single install, an unchanged repeat, and zero package writes when
scope, preflight, destination or the package plan is rejected. They make no
changes to the controller package database or to an operational host.

## Scope of component verification

Exercise SP-OPS policy rendering, configuration validation, execution guards,
and recovery paths in local regression tests. Use native component configuration
checks and operational verification for the behavior of Linux services and
Ansible modules. For DNS this means effective cache configuration, active
service, application name resolution, observable cache hits and an unchanged
repeat provisioning run on an approved host. Local DNS tests retain policy and
resolver-path validation and failure-driven rollback; they do not simulate DNS
TTL or upstream cache behavior. Other host capabilities follow the same
principle. A simulated package transaction, forwarding rule or Chrony
migration test checks SP-OPS decisions and rollback; live component behavior
requires separate approved operational evidence.

## Local qualification results

On an Ubuntu 26.04.1 LTS amd64 controller with CPython 3.14.4 and uv 0.13.5,
the working tree and a clean local clone passed locked setup, `uv pip check`,
both linters and all three tests. Repeating setup preserved the lock and
the versions of all 33 installed packages. The clean install used cached
packages. The qualified tools include Ansible Core 2.22.1, Ansible Lint
26.11.1, yamllint 1.38.0, pytest 9.2.0 and PyYAML 6.0.5. No external
collection or managed host was exercised.

Ansible Core 2.22.1 imports deprecated DSA classes from cryptography 51.0.1
during SSH agent module initialization. The SP-OPS SSH baseline requires
Ed25519. Keep the warning visible and reassess it during dependency
qualification. The tools also reported deprecated `oneline` and `tree` callbacks.

## Dependency changes

Before accepting dependency pins, test a clean sync and repeat it from the
lock. Record interpreter, Core, linter, test and collection versions. Check
package consistency, inventory loading and all relevant source and syntax tests.
Qualify each added collection with Core and the modules actually used.

## Evidence vocabulary

| Term | Required evidence |
| --- | --- |
| Planned | Accepted intent or proposed scope, identified as such |
| Implemented | Code exists for a stated behavior |
| Tested | Named checks executed with results and limits recorded |
| Verified | Required behavior demonstrated on the declared operational target |
| Supported | Explicit maintenance commitment for a capability and platform combination |
| Fail | Observed behavior differs from the requirement |
| Not tested | No execution evidence for the stated check |

Support is a policy decision. Enablement is per installation and execution
requires separate selection. Track results with revision, platform, test scope
and limitations. Keep private diagnostics outside public evidence.

Future checks include negative SSH access cases. Only separately approved
disposable machines can supply initial operational qualification. Include
recovery, independent access, repeated runs and multi-host isolation before
qualifying disruptive operations. Check-mode predictions have limits and
unsupported checks must be reported.
