# Time synchronization

SP-OPS retains the existing Chrony service. It requires a UTC timezone and
the UTC RTC convention. Preparing either convention is a separate operator
action. Define approved time sources in the installation's external
`inventory/group_vars/all.yml`.

| `sp_ops_ntp_policy` | Behavior |
| --- | --- |
| `preserve` (default) | Keep the current Chrony policy. Inspect effective synchronization without changing any source input. |
| `provider` | Keep Chrony's provider and DHCP source integration eligible. Verify effective synchronization without enforcing a source list. |
| `explicit` | Stage and activate installation-approved sources. Verify that only those sources can participate. |

Preserve and provider modes default to read-only verification and reject
stage or activate. They leave existing time and DHCP configuration in place.
Any declared server or pool list applies only in explicit mode.
Restoring provider inputs after an explicit migration uses the reviewed
rollback procedure. Selecting provider mode alone leaves Chrony's files
and process unchanged.

```yaml
sp_ops_capabilities:
  time_sync: true
sp_ops_ntp_policy: explicit
sp_ops_ntp_pools:
  - pool.example.invalid
```

Use `sp_ops_ntp_pools` for DNS pools and `sp_ops_ntp_servers` for individual
DNS names or addresses. Both lists are optional, but the selected capability
needs at least one source. For Swedish installations, prefer
`se.pool.ntp.org` when the operator approves public pool use. SP-OPS supplies
no default and supports private sources on isolated networks.

## Stage, activate and verify

Use explicit policy and the same installation, host and capability for each
operation.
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
directory, `/etc/chrony/sources.d`. In explicit mode, extra source
directories including DHCP,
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
prerequisites fail. The exclusion applies only to Chrony's NTP inputs.
SP-OPS does not disable DHCP or change addressing, routing, DNS,
per-link resolver settings, or provider network integration.

## One-time migration to explicit mode

`makestep 1 3` allows a clock jump above one second during the first
three clock updates **after the daemon starts**. At a controlled boot
this can correct an initially wrong wall clock before applications start.
A restart during normal operation can reopen that window. Activation
blocks startup-step directives because it cannot confirm the daemon has
exhausted that window. It also never invokes an immediate `chronyc makestep`.
Review any boot correction policy separately from the service's running policy.

1. **Record and back up.** Capture the effective configuration, service
   options, tracking and source reports, UTC/RTC convention and current
   DNS and route state. Back up the Chrony configuration, source files
   and service options with permissions intact. Agree on maximum offset,
   holdover duration and recovery criteria. Rehearse on an equivalent
   disposable host before scheduling the real migration.
2. **Warm an approved source.** Keep the existing selected source while
   gathering samples from the approved pool under a reviewed no-step
   runtime policy. If the running process's step policy cannot be
   established, stop and qualify the transition separately. Confirm
   the approved pool is reachable and healthy before retiring any source.
3. **Load the isolated policy in a maintenance window.** Prepare and parse
   a single Chrony configuration that retains the relevant non-source
   settings, uses only the approved source directory, and excludes inline
   sources, DHCP NTP imports and step directives. Keep network DHCP, DNS
   and routes unchanged. A source reload alone cannot discard an old
   daemon's configured source directories. If a restart is required,
   use the rehearsed holdover plan and preserve matching source samples
   where supported (`chronyc dump`, configured `dumpdir`, and reviewed
   `chronyd -r -R` options on Linux). Omit `-s`, which can set system
   time from the RTC or drift file. Holdover keeps the clock running
   during a brief daemon transition. It does not guarantee uninterrupted
   synchronized status.
4. **Verify or roll back.** After loading, compare tracking, offset,
   selected source, reachability and active source files with the approved
   policy. Confirm DHCP renewals still preserve network and DNS behavior
   and cannot add NTP sources to Chrony. On failure or missed timing
   bounds, restore the saved files and service options using the rehearsed
   no-step recovery. Check live synchronization again before retrying.
   Then use the guarded SP-OPS stage, activate and verify workflow.

[Chrony configuration and clock stepping](https://chrony-project.org/doc/4.7/chrony.conf.html) ·
[Chrony monitoring and source reload](https://chrony-project.org/doc/4.7/chronyc.html) ·
[Chrony restart and sample restoration options](https://chrony-project.org/doc/4.7/chronyd.html)
