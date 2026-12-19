# Host firewall and Docker

The initial roles target Ubuntu 26.04.1 LTS amd64. Select and enable each
capability explicitly in the external installation policy.

```yaml
sp_ops_capabilities:
  firewall: true
  docker: true
sp_ops_firewall_allow_ssh_from_anywhere: true
sp_ops_docker_log_max_size_mb: 20
sp_ops_docker_log_max_files: 5
```

Apply the firewall first, with confirmed independent recovery access. The
role establishes the inspected SSH TCP port allowance for IPv4 and IPv6
before enabling UFW. All-source SSH ingress requires explicit installation
approval with the setting above. Omission or false rejects provisioning;
source-restricted SSH policy requires separate qualification. The policy
allows outbound traffic, denies
unsolicited inbound and routed traffic, and retains Ubuntu's native DHCP
and ICMP rules. Existing unmanaged firewall rules require review. The
first activation arms a temporary systemd recovery timer to disable UFW
unless verification over the guarded connection succeeds.

Docker uses its stable iptables backend with both families enabled. UFW
loads a persistent `DOCKER-USER` ingress guard before Docker starts. It
allows established traffic and traffic originating on ordinary Docker
bridges, then drops other forwarded traffic. Docker retains its ordinary
network isolation rules. The Docker service requires UFW and checks the
presence of the guard at startup. Default bridge publication binds to
127.0.0.1. Explicit IPv4 TCP ingress for published container ports can be
enabled in the installation inventory with both of these settings:

```yaml
sp_ops_firewall_application_ports: [443, 8883]
sp_ops_firewall_application_sources: [192.0.2.0/24]
```

Apply the firewall capability explicitly after reviewing the published ports.
The guard matches the pre-DNAT published port, approved IPv4 source and
Docker bridge destination. Docker still evaluates its own forwarding rules.
Omitting both settings retains default-deny ingress. IPv6 remains default-deny.
Host networking,
macvlan, privileged containers, custom bridge naming and globally routed
container IPv6 are outside the qualified initial scope. Root and Docker
administrators can change network policy and must use reviewed deployments.

## Packages and upgrades

The role uses Docker's official signed stable APT repository, a scoped
keyring with a reviewed SHA-256 checksum, and a reviewed version set in
`playbooks/roles/sp_ops_docker/vars/main.yml`. Engine and CLI 29.10.2,
containerd 2.4.3, Buildx 0.39.1 and Compose 5.8.1 are the initial versions.
APT preferences allow the reviewed versions and exclude other versions
of those five packages. No `apt-mark hold` is used. Review upstream releases
and security fixes regularly, qualify the replacement version set and
signing key, update the role through a reviewed PR, then preview and
explicitly apply Docker on each installation. Downgrades and unrelated
package upgrades or removals require separate review. A repository update
alone cannot alter a host. Initial adoption and upgrades require a
quiescent container runtime; active workloads require planned downtime.

The packaged systemd services start automatically after configuration.
Administrative access uses sudo and the packaged Unix socket. The role
grants no Docker group membership and rejects TCP daemon listeners.
Docker's local logging driver defaults to 20 MiB per file, five files per
container and compression enabled. The two limits are positive integers.
New containers inherit the defaults; existing containers retain their
creation-time logging settings. Docker uses its standard embedded DNS
on user-defined bridges without replacing the host's resolver settings.
Advanced container DNS and host-cache verification is tracked separately.

## Operator workflow

```sh
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=firewall CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=docker CHECK=1
```

Apply the firewall and verify independent SSH and network reachability
before previewing Docker. Omit `CHECK=1` to apply the selected approved
capability. Use `ASK_BECOME_PASS=1` for interactive sudo. The native
interface sets `SP_OPS_ENV`, `SP_OPS_INSTALLATION`, `SP_OPS_TARGET` and
`SP_OPS_CAPABILITIES`, then invokes `sh playbooks/validate-local.sh provision`
with `--check` or `--ask-become-pass` where needed. First-install check mode
previews UFW packages; Docker's exact package simulation runs after signed
repository metadata is staged and before package installation. Repeat
apply verifies idempotence. Independently inspect `ufw status verbose`,
`iptables -S DOCKER-USER`, `ip6tables -S DOCKER-USER`, `systemctl is-enabled
ufw docker containerd`, `sudo docker info`, `sudo docker compose version`,
and actual application connectivity. Reload and service restart testing
requires approved recovery access. Boot persistence is configured through
native systemd units; a host reboot requires separate approval.
