# Host DNS caching

The `dns_caching` capability configures the existing `systemd-resolved`
deployment on a prepared Ubuntu host. It adds only
`/etc/systemd/resolved.conf.d/zz-sp-ops.conf`. It does not install resolver
software or write `/etc/resolv.conf`, DHCP settings, upstream DNS directives,
existing interface DNS settings or split-DNS configuration.
The managed filename sorts after Ubuntu's packaged `cache-no-negative.conf`.
SP-OPS verifies the resulting effective policy and leaves distribution files
untouched. An obsolete pre-release `90-sp-ops.conf` must be reviewed and
removed before applying the current policy.

Enable the capability explicitly in the private installation inventory:

```yaml
sp_ops_capabilities:
  dns_caching: true

# Optional. Stale caching is disabled by default.
sp_ops_dns_stale_retention_seconds: 0
```

The retention value is an integer from `0` through `3600`. Positive answers
remain subject to their record TTL; negative answers remain subject to the
DNS SOA negative TTL. `StaleRetentionSec` only retains expired records during
upstream failure and does not change either TTL.

The role requires active `systemd-resolved.service` and either the
`127.0.0.53` local stub or `nss-resolve` in `/etc/nsswitch.conf`. It verifies
NSS, the merged resolved configuration, runtime queries and resolver
statistics. On reload or verification failure, it restores the exact prior
managed drop-in and reapplies it. Resolved is reloaded when the installed
systemd unit supports reload, otherwise restarted; this happens only after a
managed configuration change. On units without reload support, the fallback
restart may briefly interrupt DNS and clear the cache; resolver status is
compared before and after to detect changes to upstream or per-link settings.

## Normal provisioning

Preview before applying:

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 \
  CAPABILITIES=dns_caching CHECK=1
```

Apply after reviewing the guarded scope. Resolved is reloaded, or restarted
when reload is unavailable, only when the managed drop-in changes. Run the
same command a second time and require no change to verify native Ansible
idempotency before live qualification.

## Operational verification

On the selected, approved host, verify the effective configuration and native
resolver statistics:

```sh
systemd-analyze cat-config systemd/resolved.conf
sudo resolvectl statistics
```

Require effective `Cache=yes` and the approved stale-retention value (zero
by default). Choose a normally resolvable application hostname with a
positive TTL and use the same name for all queries. For example:

```sh
getent ahostsv4 example.org
resolvectl query -t A example.org
resolvectl query -t A --network=no --synthesize=no --stale-data=no example.org
sudo resolvectl statistics
```

Use a hostname appropriate to the installation. The cache-only query must
succeed while the answer remains cached; compare resolver cache-hit counters
before and after. Ordinary NSS resolution should work. Do not flush the cache,
change DNS routing, configure test interfaces or induce upstream failures.
Repeat guarded `dns_caching` provisioning to verify unchanged configuration
and resolver idempotency.

Rollback on reload and verification failures remains covered by synthetic
tests. Controlled positive and negative TTL expiry, bounded stale responses
and upstream failure/recovery scenarios are deferred. Docker container DNS
verification remains separate under issue #47.
