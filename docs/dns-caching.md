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

## Isolated live qualification

The separate `make qualify-dns` operation uses the same guarded inventory,
SSH trust snapshot, target validation and interactive become path as
provisioning. It requires the capability enabled and stale retention set to
zero in the selected private inventory. It tests the actual host
`systemd-resolved` service and application NSS path.

The runner creates a short-lived network namespace and a dedicated veth pair.
It assigns a fixture DNS server only to the new host-side test link, disables
that link as a default DNS route, and limits its route-only domain to the
unique test suffix. It does not add or change addresses, routes, DHCP or DNS
settings on existing interfaces. The fixture has no default route and cannot
reach external DNS. Cleanup removes only the test link, namespace, runtime
resolved overlay and fixture files. A root-only snapshot in `/run` verifies
the original interface, route and resolver state afterward. A systemd timer
repeats cleanup if the controller connection or play is interrupted.

Run from a terminal:

```sh
make qualify-dns ENV=lab INSTALLATION=example-a TARGET=node-01 \
  CAPABILITIES=dns_caching ASK_BECOME_PASS=1
```

The qualification performs these checks:

1. Capture current resolved, NSS, interface, route and resolver state in a
   root-only temporary snapshot; require no collision with test resources.
2. Verify the persistent cache policy is `Cache=yes` with
   `StaleRetentionSec=0`.
3. Configure a temporary runtime overlay with `StaleRetentionSec=30` and
   verify the last effective merged values and runtime state.
4. Route only the generated `.invalid` test suffix over the dedicated veth.
   Queries are absolute names (trailing root dot), the test link has
   `DefaultRoute=no`, and all other names retain their existing resolver
   routes.
5. Query positive and nonexistent names through `getent ahostsv4`. Verify
   fixture-side query counters prove positive and negative cache hits before
   their five-second TTLs, then re-query after expiry and verify counter
   increments. A negative `getent` result is expected and checked explicitly.
6. Warm a positive answer, wait past its TTL, return SERVFAIL from the fixture
   and measure stale responses relative to the fixture's TTL-expiry timestamp.
   Repeat before 30 seconds and after 30 seconds. Separately test a silent
   upstream with a bounded 45-second client wait; record that upstream timeout
   can consume part or all of the stale-retention interval.
7. Restore the fixture to healthy responses and verify a fresh answer and
   increased fixture query counter, demonstrating recovery through resolved.
8. Remove the runtime overlay, reload or restart resolved, verify effective stale
   retention is back to zero, and confirm the persistent cache policy remains.
9. Run cleanup on success or failure; the watchdog timer provides cleanup if
   the run is interrupted. Verify existing interface addresses, routes, NSS,
   `/etc/resolv.conf`, DHCP and resolved per-link DNS state are unchanged.

Rollback on reload and verification failures is covered by synthetic tests.
Do not deliberately cause a resolver reload or verification failure on a live
host to test rollback.

To restore or verify the normal managed policy independently:

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 \
  CAPABILITIES=dns_caching ASK_BECOME_PASS=1
```

The live qualification does not verify Docker container DNS; that remains
separate under issue #47.
