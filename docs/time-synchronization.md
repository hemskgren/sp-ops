# Time synchronization

SP-OPS retains the existing Chrony service. It requires a UTC timezone and
the UTC RTC convention. Preparing either convention is a separate operator
action. Define approved time sources in the installation's external
`inventory/group_vars/all.yml`.

```yaml
sp_ops_capabilities:
  time_sync: true
sp_ops_ntp_pools:
  - pool.example.invalid
```

Use `sp_ops_ntp_pools` for DNS pools and `sp_ops_ntp_servers` for individual
DNS names or addresses. Both lists are optional, but the selected capability
needs at least one source. For Swedish installations, prefer
`se.pool.ntp.org` when the operator approves public pool use. SP-OPS supplies
no default and supports private sources on isolated networks.

## Stage, activate and verify

Use the same explicit installation, host and capability for each operation.
Add `ASK_BECOME_PASS=1` from a terminal for interactive sudo. The native
launcher uses `SP_OPS_TIME_ACTION` with `provision`. Use `--check` or
`--ask-become-pass` as appropriate.

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=time_sync TIME_ACTION=stage CHECK=1
```

After approval, repeat stage with `CHECK=1` omitted. Stage is the default.
It writes only `/etc/chrony/sources.d/90-sp-ops.sources.pending`, which
Chrony ignores. It also reports current tracking, selected source and
system clock offset. A staged file does not establish synchronization.

After separate approval, preview `TIME_ACTION=activate CHECK=1`. The host
must already meet the isolation and synchronization prerequisites below.
An approved apply uses `TIME_ACTION=activate` without `CHECK=1`.
It publishes the staged source list and uses Chrony's native source reload.
The warmed approved source is retained. The daemon is not restarted and
no clock-step command runs. If reload or the synchronization check
fails, the role removes the new file and reloads the prior policy. It
rejects replacing a different active managed file during a live handover.

Use `TIME_ACTION=verify` to check the published policy and runtime
synchronization. Verification reads the selected source's original
Chrony name, reachability, tracking status and offset. For DNS pools the
role checks that resolution works on the host before publish and lets
Chrony rotate members. It never uses a frozen IP list or reverse DNS to
establish pool membership. DNS and NTP are subject to the installation's
network trust policy.

## Isolation prerequisites

Activation and verification require the running Chrony service to use an
unchanged, root-owned default configuration with one active source
directory, `/etc/chrony/sources.d`. Extra source directories including DHCP,
included configuration, inline sources, local reference clocks and automatic
step rules fail closed. Every active source file and every running source
must be approved. A recently reachable, approved source must already be
selected. Unresolved running sources fail the guard.

A host with an existing non-isolated configuration requires an approved
one-time migration. Establish and observe the approved pool before retiring
the current sources. Review the daemon's startup options, step policy and
any provider or DHCP integration as part of that migration. Verify the
resulting isolated configuration was loaded before using activation. This
role leaves the running daemon and its current sources intact when those
prerequisites fail.

[Chrony source files](https://chrony-project.org/doc/4.7/chrony.conf.html) ·
[Chrony monitoring and source reload](https://chrony-project.org/doc/4.7/chronyc.html)
