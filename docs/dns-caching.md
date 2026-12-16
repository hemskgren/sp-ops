# Host DNS caching

The `dns_caching` capability configures the existing `systemd-resolved`
deployment on a prepared Ubuntu host. It adds only
`/etc/systemd/resolved.conf.d/90-sp-ops.conf`. It does not install resolver
software and does not write `/etc/resolv.conf`, network configuration,
DHCP settings, resolved upstream directives or per-link DNS settings.

Enable the capability explicitly in the private installation inventory:

```yaml
sp_ops_capabilities:
  dns_caching: true

# Optional; 0 disables stale caching. The default is 0.
sp_ops_dns_stale_retention_seconds: 30
```

The retention value must be an integer from `0` through `3600`. Stale caching
is disabled by default. A value of `30` is suitable for the initial isolated
live test. It is bounded stale retention, not an extension of normal TTL.

The role requires an active `systemd-resolved.service` and an application
resolver using `127.0.0.53`. It verifies NSS with `getent` and reads effective
resolver status and statistics with `resolvectl`. It preserves
`/etc/resolv.conf` byte-for-byte and fails if it observes an unexpected change.

The role enables normal resolved caching. It does not override positive or
negative TTL values supplied by DNS: positive records expire at their record
TTL and negative answers expire at their DNS SOA negative TTL. When stale
retention is enabled, systemd-resolved may serve an answer within the bounded
retention period only after upstream failure; recovery must be observed after
the upstream returns.

## Preview and apply

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 \
  CAPABILITIES=dns_caching CHECK=1
```

Approve the preview, then repeat without `CHECK=1`. The role reloads
systemd-resolved only when the drop-in changes. A repeat run is unchanged.
Do not apply while dbmap1 or an unrelated private installation is using
configuration that has not been reviewed.

The equivalent native command is:

```sh
SP_OPS_ENV=lab SP_OPS_INSTALLATION=example-a SP_OPS_TARGET=node-01 \
  SP_OPS_CAPABILITIES=dns_caching sh playbooks/validate-local.sh provision --check
```

## Live test procedure

Live access requires explicit approval and the existing interactive become
workflow for an account that needs a sudo password:

```sh
make provision ENV=lab INSTALLATION=dbmap-lab TARGET=node-01 \
  CAPABILITIES=dns_caching ASK_BECOME_PASS=1
```

Use an isolated DNS test fixture with a low positive TTL and a low negative
TTL. Do not query or change production or shared DNS infrastructure. The
fixture must provide independent positive and nonexistent names and remain
outside the normal per-link and upstream DNS path unless the host's test setup
explicitly isolates it.

1. Before configuration, record `/etc/resolv.conf`, `resolvectl status`,
   `resolvectl statistics`, the link DNS settings and DHCP source.
2. Configure the host from the guarded preview and apply only after approval.
3. Verify `getent ahostsv4 <positive-fixture-name>` and
   `getent ahostsv4 <missing-fixture-name>` use the host NSS path.
4. Verify a cache miss, then a cache hit with `resolvectl query` and
   `resolvectl statistics`.
5. Wait past the positive TTL, query again and verify a new cache insertion.
6. Verify NXDOMAIN and the negative SOA TTL: wait past it, then query again
   and verify a new negative cache insertion.
7. With stale retention set to `30`, stop the isolated upstream fixture.
   Verify only the already-known answer remains available for at most 30
   seconds after expiry, and that an unknown or newly requested name fails.
8. Restore the fixture and verify cache/recovery statistics and normal answers
   return without manual stale-state intervention.
9. Repeat the preview and apply to prove idempotence.
10. Restore stale retention to `0` only under a separately approved change.

The live procedure must retain independent recovery access and preserve
DHCP-provided DNS, cloud-provider DNS, per-link DNS and split-DNS behavior.
