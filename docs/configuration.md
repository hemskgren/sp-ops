# Configuration boundaries

The authoritative configuration lives outside every automation checkout.
The intended layout below is relative to an operator-selected external root.
Only the files in use need to exist.

```text
environments/lab/installations/example-a/
  inventory/
    hosts.yml
    group_vars/all.yml
```

The [single-host example](../inventories/examples/single-host) illustrates the
minimum static inventory and identity. The host alias is stable, the address
is fictitious and the installation declares schema version 1. No optional
settings, secret, application, backup, log or PKI directories are required.
For eventual SSH access add independently verified trust in that installation's
`ssh/known_hosts` and provide an approved login externally. Private keys stay
outside the checkout and configuration tree.

The [multi-host example](../inventories/examples/multi-host) belongs to a
different installation. It reuses an alias safely only when loaded separately.
The second host also belongs to a service group. The example permits a future
base capability and disables Docker. Neither action runs. All addresses use
the reserved example.invalid namespace. Never use these files as live targets.

## Loading rules for future operations

Select exactly one environment and installation and load only its inventory.
Compare both identities with the requested selection. Resolve variables
relative to that inventory. A host-specific setting in `host_vars/node-02.yml`
can override a group default, for example a time source. Give each role its
own namespaced settings. An overriding dictionary can replace the whole value,
so declare the capability map in one place and omit unused keys.

[.env.example](../.env.example) shows an optional path reference. No file
is loaded automatically. Never store credentials there. Future local discovery
may use defaults. Remote selections must be explicit. No operation can mix
credentials, trust stores or inventory across installations.
