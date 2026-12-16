# Base host provisioning

The `base` capability in this increment ensures Ubuntu's `acl` package is
present. It supplies the standard `getfacl` and `setfacl` tools used for POSIX
file access control. The role leaves existing ACLs alone. It uses the host's
existing APT sources and package metadata. When `acl` is missing, APT must
simulate a transaction limited to installing and configuring that package.
The role requests no removals, recommendations, cache refresh, or upgrade
of an installed `acl`. The actual install can download the package and
run its normal package scripts. No SSH, firewall, Docker or application
settings are part of the role.

The target must pass the read-only preflight for Ubuntu 26.04.1 LTS amd64,
including compatible Python, root or sudo access, and one independently
verified SSH peer key. The operator must explicitly enable `base` in the
selected installation's external `inventory/group_vars/all.yml` file.

```yaml
sp_ops_capabilities:
  base: true
```

Preview an approved host before approving changes. Use its exact inventory
alias and select `base` explicitly. Add `ASK_BECOME_PASS=1` on a terminal
when the account requires interactive sudo.

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=base CHECK=1
```

The preview displays the inspected scope and reports whether a package
installation is needed. It contacts the host for preflight and APT
simulation. Apply only after approving that scope by repeating the command
with `CHECK=1` omitted. An installed package results in no install task.
An unsupported or ambiguous target, untrusted peer, failed preflight or
broader APT transaction stops the run before a package change. Check mode
does not validate repository availability at download time, and package
metadata can change between preview and apply. Apply repeats the simulation.

The equivalent native command uses the same controlled Ansible launcher
and play.

```sh
SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a SP_OPS_TARGET=node-01 \
  SP_OPS_CAPABILITIES=base sh playbooks/validate-local.sh provision --check
```

Use the native `--ask-become-pass` option for interactive sudo. The
controller uses the transport guard before every SSH connection, including
role tasks. The external inventory and trust files remain operator-owned
across checkouts and updates.
