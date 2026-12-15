# Getting started locally

Use Git, GNU Make, uv and Python 3.14 on the controller. Target validation
also needs the OpenSSH client and Linux iproute2. Run from the checkout root.

```sh
make setup
uv pip check
make lint
make test
```

Setup runs `uv sync --locked` in `.venv`. It needs package index access or a
populated cache. It uses no external Ansible collection and changes no
installation files.

## Validate an installation

Place the inventory outside the checkout using the documented layout.
Select an environment, installation and one exact inventory host or group.
[Configuration](configuration.md)

```sh
export SP_OPS_LOCAL=/path/to/external-config
make validate ENV=lab INSTALLATION=example-a TARGET=node-01
```

Use `TARGET=managed_hosts` for the whole managed group. A successful check
shows the selected aliases, effective SSH destinations, ports and resolved
addresses. It also shows any recorded enablement policy. Leave `CAPABILITIES`
unset for normal validation. A comma-separated capability selection is
checked independently and fails for unknown, disabled or unavailable
capabilities. No Phase 1B command executes them.

The native launcher runs the same controller-only Ansible play as Make.
It sets up a temporary Ansible home and runs `ansible-playbook -i localhost,`
with the checked-in validation configuration. Use the launcher so ambient
Ansible configuration and plugin settings cannot change the run.

```sh
SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a SP_OPS_TARGET=node-01 \
  sh playbooks/validate-local.sh
```

Use `SP_OPS_CAPABILITIES` for the native form of `CAPABILITIES`. The two
forms use the same `SP_OPS_LOCAL` and optional `.env` defaults. Validation
checks configuration, machine identity and local name resolution. The result
does not establish SSH trust, privileges or port reachability.

## Validate SSH readiness

After the operator prepares the server and registers the independently
verified host key in the installation's `ssh/known_hosts`, use the same
selection with the trust check.

```sh
make validate-ssh ENV=lab INSTALLATION=example-a TARGET=node-01
```

For the native launcher, set `SP_OPS_VALIDATE_SSH=1` along with the same
`SP_OPS_ENV`, `SP_OPS_INSTALLATION` and `SP_OPS_TARGET` variables. This check
uses `ssh-keygen` and `ssh -G` locally. See the
[trust workflow](ssh-trust.md) and [client policy](ssh-cryptography.md).

## Inspect the shipped examples

These inventory commands inspect the synthetic groups independently of
target validation.

```sh
.venv/bin/ansible-inventory -i inventories/examples/single-host/hosts.yml --graph
.venv/bin/ansible-inventory -i inventories/examples/multi-host/hosts.yml --graph
```

Expect one and two managed nodes respectively. Only the second example has
a service group, with `node-02` as its sole member. For an isolated target
validation trial, copy one example into a temporary external installation and
use documentation addresses such as `192.0.2.21` and `2001:db8::21` instead
of the reserved example hostnames.
