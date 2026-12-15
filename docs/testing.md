# Testing and evidence

## Available local checks

| Make target | Native command | Scope |
| --- | --- | --- |
| `help` | Read the Makefile | Local command list |
| `setup` | `uv sync --locked` | Synchronize the project environment |
| `test` | `.venv/bin/python -m pytest -q` | Synthetic YAML, native inventory loading and Git exclusions |
| `lint` | Commands below | Five YAML files including the collection manifest |

Run the two lint commands from the checkout with the project tools on PATH.

```sh
.venv/bin/yamllint inventories/examples requirements.yml
PATH="$PWD/.venv/bin:$PATH" .venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml
```

The [inventory checks](getting-started.md) use `ansible-inventory --list`
to compare group membership and effective host variables with each fixture.
They make no host connections and provide no operational target protection.

## Local qualification results

On an Ubuntu 26.04.1 LTS amd64 controller with CPython 3.14.4 and uv 0.13.5,
the working tree and a clean local clone passed locked setup, `uv pip check`,
both linters and all three tests. Repeating setup preserved the lock and
the versions of all 33 installed packages. The clean install used cached
packages. The qualified tools include Ansible Core 2.22.1, Ansible Lint
26.11.1, yamllint 1.38.0, pytest 9.2.0 and PyYAML 6.0.5. No external
collection or managed host was exercised.

The tools emitted upstream deprecation notices for DSA and the `oneline`
and `tree` callbacks. Ansible Lint reported no rule violations. Recheck
these notices when upgrading Core or its dependencies.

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

Future checks include negative selection and access cases, clean checkout
replacement, isolated public CI and secret scanning. Only separately approved
disposable machines can supply initial operational qualification. Include
recovery, independent access, repeated runs and multi-host isolation before
qualifying disruptive operations. Check-mode predictions have limits and
unsupported checks must be reported.
