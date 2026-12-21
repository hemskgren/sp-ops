# Time synchronization

SP-OPS retains the existing Chrony service. It requires a UTC timezone and
the UTC RTC convention. Preparing either convention is a separate operator
action. Define approved time sources in the installation's external
`inventory/group_vars/all.yml`.

| `sp_ops_ntp_policy` | Behavior |
| --- | --- |
| `preserve` (default) | Keep the current Chrony policy. Inspect effective synchronization without changing any source input. |
| `provider` | Keep Chrony's provider and DHCP source integration eligible. Verify effective synchronization without enforcing a source list. |
| `explicit` | Migrate, stage and activate installation-approved sources. Verify that only those sources can participate. |

Preserve and provider modes default to read-only verification and reject
stage, activate or migrate. They leave existing time and DHCP configuration in place.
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

The [host baseline workflow](getting-started.md#provision-an-approved-host-baseline)
uses effective-policy verification whenever `time_sync` is enabled. It
stops on an unmet migration prerequisite. Stage, activate and the one-time
migration below are separate explicitly approved operations.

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

Use `TIME_ACTION=migrate` only after approving the selected host, installation,
explicit NTP policy, maintenance window and independent recovery access.
Preview first; it inspects the installed Chrony version, existing daemon and
source files, current synchronization, source name resolution and candidate
configuration parsing, without writing or restarting the service.

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=time_sync TIME_ACTION=migrate CHECK=1
```

Apply the separately approved migration:

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=time_sync TIME_ACTION=migrate
```

Add `ASK_BECOME_PASS=1` for interactive sudo. The native equivalent is:

```sh
SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a SP_OPS_TARGET=node-01 \
  SP_OPS_CAPABILITIES=time_sync SP_OPS_TIME_ACTION=migrate \
  sh playbooks/validate-local.sh provision --check
```

Omit `--check` for apply. The migration is independent of staging and
activation. It installs the managed active source file directly; the host
baseline subsequently verifies the resulting policy. A repeat migration on
an already isolated, verified host reports zero changes.

The initial automated migration qualifies the Ubuntu-packaged Chrony 4.8
service with its reviewed original source directories, startup step rule
and supported non-source settings. Unexpected service options, other
configurations, existing managed files, unresolved approved source names,
or an unhealthy incumbent require review. The operation:

1. Saves the original main configuration and active source files in a private
   root-owned recovery directory and checks the copies against their original
   SHA-256 digests. It records current synchronization and static network settings.
2. Disables automatic stepping using the two-argument `chronyc makestep 1 0`
   command (zero future updates eligible for stepping). It persists a no-step
   version of the original policy, retaining its source inputs and running
   daemon. The command without arguments would force a clock step and is
   never used. Approved sources warm with `noselect` while the incumbent
   remains selected. At least six measurements and the original source name
   are required before allowing a candidate to be selected.
3. Verifies the selected approved source and remaining clock correction
   at or below 100 ms before replacing source files. Installs the parsed
   isolated policy, retaining effective non-source settings, and performs
   one controlled restart without a step rule or a clock-setting option.
   Linux holdover retains clock compensation during the brief restart;
   continuous synchronized status is not guaranteed. The restart and
   synchronization wait share a 90-second bound.
4. Verifies the actual running daemon, exclusive approved sources, absence
   of unresolved peers, measured correction and unchanged addressing,
   routing and DNS policy. DHCP NTP files and hooks remain untouched outside
   Chrony's source inputs. On a subsequent natural DHCP renewal, use
   `TIME_ACTION=verify` to confirm continued synchronization.

An operation failure before restart removes only the newly created warming
file and restores the original sources if needed. If a restart has been
attempted, rollback stops the new daemon, restores the original source
files and starts Chrony using the previous policy with the startup step
rule removed. Once original-source synchronization is verified, it restores
the exact original persistent configuration without another restart. The
running recovery daemon deliberately retains its no-step policy; review
this distinction before retrying or restarting the service. Original
configuration and the private recovery directory are retained for review.
If recovery itself fails or the connection is lost, use independent access
and the reported backup location to inspect and recover the service. The
Ansible rescue path cannot execute through a lost connection. No automatic
host reboot or network configuration change is performed.

[Chrony configuration and clock stepping](https://chrony-project.org/doc/4.7/chrony.conf.html) ·
[Chrony monitoring and source reload](https://chrony-project.org/doc/4.7/chronyc.html) ·
[Chrony restart and sample restoration options](https://chrony-project.org/doc/4.7/chronyd.html)
