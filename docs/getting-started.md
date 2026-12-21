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
make validate ENV=lab INSTALLATION=example-a TARGET=node-01
```

Use `TARGET=managed_hosts` for the whole managed group. A successful check
shows the selected aliases, effective SSH destinations, ports and resolved
addresses. It also shows any recorded enablement policy. Leave `CAPABILITIES`
unset for normal validation. A comma-separated capability selection is
checked independently and fails for unknown, disabled or unavailable
capabilities. No Phase 1B command executes them.

The default external root is `~/github/sp-ops-local`. Set `SP_OPS_LOCAL`
in the environment or local `.env` to select another external root.
The native launcher runs the same controller-only Ansible play as Make.
It sets up a temporary Ansible home and runs `ansible-playbook -i localhost,`
with the checked-in validation configuration. It prints the actual Ansible
executable and arguments before starting, without printing its environment.
Use the launcher so ambient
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

## Inspect a prepared host

After approving a connection to one prepared host, run the local SSH
readiness check, then use its exact inventory alias for preflight.

```sh
make preflight ENV=lab INSTALLATION=example-a TARGET=node-01
```

The equivalent native launcher command uses the same Ansible action and
guards.

```sh
SP_OPS_PREFLIGHT=1 SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a \
  SP_OPS_TARGET=node-01 sh playbooks/validate-local.sh
```

Preflight requires one effective numeric address. Set a literal destination
or use the installation's permitted OpenSSH `AddressFamily` directive when
that yields one address. Leave capability selection empty. Preflight runs
fresh SSH sessions. A concise target summary shows the environment,
installation, inventory alias, configured and effective SSH destinations,
connected address, user, port and actual remote hostname before provisioning
roles run. Preflight also reports the authenticated peer, negotiated
algorithms, native OpenSSH versions, platform, Python, administration and
basic system facts. Routes, local resolver status, time synchronization and
package or service conflicts are informational. The name-service check uses
`localhost` and the resolver configuration locally on the host. External
DNS reachability is outside the check.

Use `make preflight` for direct root access or passwordless sudo. If the
account requires a sudo password, run this from a terminal on the controller.

```sh
make preflight-interactive ENV=lab INSTALLATION=example-a TARGET=node-01
```

Enter the selected host account's sudo password at Ansible's masked prompt.
For the native launcher, use `sh playbooks/validate-local.sh --ask-become-pass`
with `SP_OPS_PREFLIGHT=1` and the same selection variables.
Ansible keeps the password in memory for the run and sends it only
to the guarded sudo session. Leave passwords out of inventory and command
arguments.

Preflight gathers facts as the SSH user. If that user is non-root, it
checks `id -u` through Ansible's sudo plugin over a fresh, revalidated
SSH connection. Both sudo modes ignore cached credentials. Connection
failure, platform mismatch, missing or unsupported Python at
`/usr/bin/python3`, or failed root verification returns a failure status.
The shell probe still returns basic facts when Python is missing. Keep
diagnostics private.

## Provision an approved host baseline

Enable the desired host capabilities in the external installation inventory.
Approve the selected host, policy and projected changes before apply. From
the checkout, preview the complete enabled host baseline and then apply it:

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=baseline CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=baseline
```

Add `ASK_BECOME_PASS=1` for interactive sudo. The native equivalent is:

```sh
SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a SP_OPS_TARGET=node-01 \
  SP_OPS_CAPABILITIES=baseline sh playbooks/validate-local.sh provision --check
```

Omit `--check` for apply. The plan selects only enabled `base`, `git`,
`time_sync`, `dns_caching`, `security_updates`, `logging`, `firewall` and
`docker`, in that order. The firewall role verifies SSH protection on a fresh
guarded connection before Docker can run. Application delivery, certificate
upload and backup operations remain separate explicit selections. Use
`CAPABILITIES=base` or another individual capability as before.

Every selected policy is validated before connecting. The plan shows explicit
logging and DNS tuning overrides. Omitted values use the documented role
defaults. The baseline reports
completed capabilities, disabled capabilities (skipped), failures and blocked
capabilities. A failed role stops subsequent writes and returns a nonzero
status. Previously completed roles retain their changes; correct the reported
problem before retrying. An unreachable host terminates the Ansible run, and
the last reported starting capability and native recap identify the interruption.
Check mode previews each reachable role without changing its configuration.
If the firewall must first be installed or changed, Docker preview is reported
as blocked until the firewall is actually applied. Docker performs its full
prerequisite and transaction checks on apply. Review each role's check-mode
limits. A successful preview with blocked capabilities is incomplete.

The baseline verifies the configured time policy. Explicit NTP mode requires
a previously isolated and synchronized Chrony daemon. Follow the
[separately approved migration workflow](time-synchronization.md#one-time-migration-to-explicit-mode)
with `CAPABILITIES=time_sync TIME_ACTION=migrate` when the guard reports that
prerequisite is missing. Individual staging and activation remain separately
approved operations. No migration or clock step is performed by baseline
provisioning.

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
