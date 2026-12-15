# Getting started locally

Use a fresh checkout with Git, GNU Make, uv and Python 3.14 available.
Run these commands from the repository root.

```sh
make setup
uv pip check
make lint
make test
```

Setup runs `uv sync --locked` to create or synchronize `.venv`. It installs
Ansible Core and the development tools from the reviewed lockfile. It needs
package index access or a populated cache. No environment activation or
external Ansible collection is required. Repeat setup after a Git update.

## Inspect the synthetic inventory

These commands read inventory locally without opening SSH connections.

```sh
.venv/bin/ansible-inventory -i inventories/examples/single-host/hosts.yml --graph
.venv/bin/ansible-inventory -i inventories/examples/multi-host/hosts.yml --graph
```

Expect one and two managed nodes respectively. Only the second example has
a service group, with `node-02` as its sole member. Use `--list` in place of
`--graph` on these examples to inspect the effective installation variables.
The [local tests](testing.md) verify both examples automatically.

Setup performs no system installation, configuration migration or managed
operation. The foundation has no operational validation, preflight or
provisioning commands.
