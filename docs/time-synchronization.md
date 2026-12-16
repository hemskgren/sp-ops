# Time synchronization

This capability retains the existing active Chrony service. It requires the
Ubuntu Chrony layout with `/etc/chrony/sources.d` in the expanded
configuration. An installation supplies its own approved server names or IP
addresses in external `inventory/group_vars/all.yml`.

```yaml
sp_ops_capabilities:
  time_sync: true
sp_ops_ntp_servers:
  - ntp.example.invalid
```

Replace the example with approved sources. For Swedish installations,
prefer `se.pool.ntp.org` when the operator approves public pool use.
International or isolated installations should list their own approved
sources. SP-OPS supplies no default server. Each entry is a Chrony
`server` directive, so a DNS pool name supplies a server for that entry
instead of enabling Chrony's multi-member `pool` behavior.

The host must use UTC as its timezone and interpret an RTC as UTC when
present. Check mode and apply both verify that convention and stop if
it differs. Preparing a non-UTC host is a separate operator action.
Preview the scope through the
existing guarded provisioning path.

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=time_sync CHECK=1
```

Use `ASK_BECOME_PASS=1` from a terminal for interactive sudo. The native
launcher uses `provision --check` with the usual explicit selection
variables. Inspect the reported `synchronized_to_approved_source` status.
It requires normal Chrony tracking, a valid stratum, and a recently
reachable selected source from the installation list. The report includes
Chrony's measured system clock offset in seconds. A running service can
report false.

After separate approval, apply stages a managed source list at
`/etc/chrony/sources.d/90-sp-ops.sources.pending`. Chrony does not load the
pending suffix. Apply leaves existing sources and daemon settings in place.
It does not reload, restart, run `makestep`, or contact the declared sources
to qualify them. An unchanged repeat leaves the pending file untouched.
Activation is a separate approved operation. Review the existing stepping
policy and provider or DHCP sources before activation, then verify the
runtime source again. A staged file does not establish synchronization.

[Chrony source files](https://chrony-project.org/doc/4.7/chrony.conf.html) ·
[Chrony monitoring](https://chrony-project.org/doc/4.7/chronyc.html)
