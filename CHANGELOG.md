# Changelog

## Unreleased
- Added explicit host baseline provisioning and an independently approved
  Chrony migration with no-step verification and recovery.
- Simplified application checkout, initialization, certificate delivery and
  deployment checks. Support shared checkouts at one pinned revision with
  independent application identities and state.
- Display authenticated target identity before provisioning and improve
  permission diagnostics and existing SSH/Vault operator guidance.

- Added opt-in UFW host and Docker ingress protection, reviewed Docker
  package versions, local-only daemon access and bounded container logs.

- Added independent opt-in Ubuntu unattended security updates without
  automatic machine reboot and bounded persistent journald storage.

- Added opt-in systemd-resolved host DNS caching without replacing DHCP,
  upstream, per-link or split-DNS settings. Stale retention is disabled by
  default and is separately configurable.
- Use native resolver configuration, service and cache checks for host DNS
  qualification. Removed the advanced synthetic DNS qualification workflow.
- Resolved is reloaded when supported, with restart fallback only after a
  managed policy change.

- Added guarded Chrony activation on isolated, synchronized daemons and
  verification by original source name for DNS pools.
- Added opt-in Chrony source staging and verification of the currently
  selected time source.

- Added opt-in base provisioning for the Ubuntu ACL tools, including a
  preview and guarded, idempotent application on a single selected host.

- Added an interactive Ansible sudo prompt for guarded, read-only host
  preflight alongside the default passwordless check.

- Added guarded, read-only host preflight through the native Ansible SSH
  transport, with negotiated SSH evidence and Python-free diagnostics.

- Added local SSH readiness validation for prepared servers with independently
  verified OpenSSH pins and a versioned client cryptographic baseline.

- Added external installation and target validation through Make and native
  Ansible, including local controller protections and SSH destination checks.

- Added local dependency declarations, example inventories, repository hygiene
  tests and architectural decisions.
- Locked the control toolchain and added native Ansible inventory loading to
  the local tests. Use `make setup` to synchronize the project environment.
