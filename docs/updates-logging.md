# Security updates and host logging

These independently selectable capabilities use Ubuntu's existing
unattended-upgrades and systemd-journald on the qualified platform. Enable
only the capabilities appropriate to the external installation.

```yaml
sp_ops_capabilities:
  security_updates: true
  logging: true
sp_ops_journal_max_use_mb: 256
```

The journal limit defaults to 256 MiB and accepts a positive integer in MiB
within systemd's byte range.

## Security updates

The role requires unattended-upgrades installed and the existing
`apt-daily.timer` and `apt-daily-upgrade.timer` enabled and active.
It verifies the Ubuntu security origins including the release and ESM
origins where configured. Additional origins or provider-specific patterns
require review before adoption. It adds a single
`/etc/apt/apt.conf.d/zz-sp-ops-security-updates` drop-in selecting daily
package-list refresh and unattended updates and explicitly disabling
automatic machine reboot. Existing source definitions, package exclusions
and unrelated administrator settings are preserved. The role verifies
effective settings and reports the pending reboot marker. It does not force
an upgrade, run an APT refresh, or start a stopped timer. A host without
the native service or enabled timers needs separate preparation. Ubuntu
package scripts and needrestart can restart individual services during
normal scheduled upgrades. Machine reboot remains operator-controlled.

## Persistent journal

The logging role requires active journald with reload support. It writes
`/etc/systemd/journald.conf.d/zz-sp-ops.conf` with `Storage=persistent`
and the selected `SystemMaxUse` limit. Existing conflicting storage
settings require review before adoption. It preserves free-space limits,
compression, syslog forwarding, rotation and retention settings. It checks
effective precedence before reloading and flushes to persistent storage
only following a changed policy. A repeat apply is unchanged. Individual
active journal files can temporarily exceed the configured total; normal
journald rotation enforces space limits. The role reports measured use
and verifies persistent files. It does not force rotation, vacuum or
artificial log volumes. Service-specific and container log limits are
separate future work.

Both roles restore the prior managed drop-in if verification fails. Journal
rollback reloads the restored configuration when the new policy was loaded.

## Operator workflow

Preview each selected capability before applying. Add `ASK_BECOME_PASS=1`
in a terminal when interactive sudo is required.

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=security_updates CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=logging CHECK=1
```

Apply after approving the preview by omitting `CHECK=1`. Repeat each apply
to verify zero changes. Check mode reports the intended policy file changes;
effective verification of a new policy requires apply. The native
equivalent sets `SP_OPS_ENV`, `SP_OPS_INSTALLATION`, `SP_OPS_TARGET`,
and `SP_OPS_CAPABILITIES` and calls `sh playbooks/validate-local.sh provision`
with `--check` or `--ask-become-pass` as appropriate.

Independently verify using `apt-config dump`,
`systemctl list-timers apt-daily.timer apt-daily-upgrade.timer`,
`systemd-analyze cat-config systemd/journald.conf`, and
`journalctl --disk-usage`. Read `/run/reboot-required` for pending reboot
status. On an approved test host, a single identifiable `logger` entry
and retrieval from the persistent journal directory verifies the actual
logging path. Scheduled security upgrade execution follows Ubuntu's
existing cadence. Retention under representative log volume and actual
security package installation require separate evidence.
