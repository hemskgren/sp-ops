# Configuration and inventory

Each installation has its own static Ansible inventory. SP-OPS reads one
installation per validation. Use stable host aliases and put inventory and
SSH settings outside the checkout.

```text
environments/lab/installations/example-a/
  inventory/
    hosts.yml
    group_vars/all.yml
```

The [single-host example](../inventories/examples/single-host) has the minimum
files. The [multi-host example](../inventories/examples/multi-host) belongs to a
different installation. It reuses an alias and adds a service group.
The checked-in hostnames under `example.invalid` are placeholders. A target
check requires actual resolution or a literal test address.

## Find the external root and select an installation

Set `SP_OPS_LOCAL` to an absolute, external configuration root or put it in
a Git-ignored `.env` in the checkout. The environment value wins. If neither
is set, SP-OPS uses `~/github/sp-ops-local`. See the
[example settings file](../.env.example).

A `.env` can also set `SP_OPS_DEFAULT_ENV` and `SP_OPS_DEFAULT_INSTALLATION`
for validation. Command selections take precedence. Values are literal, can be
quoted and may have trailing comments. Files with duplicate or unrecognized
keys fail validation. Shell commands and expansions are never evaluated.
Use an absolute path, and keep credentials out of this file.

Environment and installation names use lowercase ASCII letters, digits,
hyphens and underscores, starting with a letter or digit. Select one exact
inventory host or group each time. Use `managed_hosts` to select the entire
managed group by name. Empty selections, Ansible patterns, `all` and
`ungrouped` are rejected.

## Inventory and schema

Use Ansible's static YAML inventory format with a single `all` root and a
`managed_hosts` group containing all hosts. Additional groups can select
subsets. An alias can appear in more than one group. Repeated inline variables
must agree. Host aliases and group names must be distinct.

Declare `sp_ops_schema_version: 1`, `sp_ops_environment` and
`sp_ops_installation` in `inventory/group_vars/all.yml` or `all.yaml`.
The two names must match the selected directory. An optional
`sp_ops_capabilities` map belongs in that same file. Use boolean values.
The recognized keys are `base`, `git`, `admin_access`, `ssh_hardening`, `firewall`,
`security_updates`, `time_sync`, `logging`, `dns_caching`, `fail2ban`, `docker`,
`application_checkout`, `application_initialize`, `application_certificates`
and `application_deploy`, `backup_create`, `backup_store`, and
`backup_restore`. Omitted capabilities
are disabled. A policy may record an enabled capability for future use.
The available roles are [base provisioning](base-provisioning.md),
[time synchronization](time-synchronization.md) and
[DNS caching](dns-caching.md), [security updates and host logging](updates-logging.md),
[host firewall and Docker](docker-firewall.md), and
[application source and certificate delivery](application-delivery.md).
See [application database and broker backup](application-delivery.md#application-database-and-broker-backup)
for the optional installation-specific backup declaration.
Select `CAPABILITIES=baseline` to apply the enabled host capabilities using
the [baseline workflow](getting-started.md#provision-an-approved-host-baseline).
The baseline is a selection, so do not add `baseline` as an inventory capability.

[Capability decision](adr/0004-capabilities.md)

The connection settings accepted in this phase are `ansible_host`,
`ansible_user`, `ansible_port` and `ansible_connection`. Only `ssh` and
`ansible.builtin.ssh` are supported. The host alias is the SSH destination
when `ansible_host` is absent. Use literal values. Ansible applies the usual
group and host variable precedence, so a port in `host_vars/node-02.yml`
can override a group port. Use one flat `.yml` or `.yaml` file per known group
or host in `group_vars` and `host_vars` respectively. The validator rejects
unrecognized keys, templated connection values and unsafe connection
overrides before loading the inventory. [Ansible inventory guide](https://docs.ansible.com/projects/ansible/latest/inventory_guide/intro_inventory.html)

The selected root, installation directories and input files must be
non-writable by group and others. Inventory and SSH paths under the resolved
root must use regular files and directories without symlinks. The selected
installation and checkout must be separate directory trees, even when their
common parent is used as the configuration root. No secrets,
trust stores, application, backup, log or PKI directories are required for
inventory validation. SSH readiness adds the selected installation's
`ssh/known_hosts` with independently verified host public keys.
[SSH trust workflow](ssh-trust.md)
