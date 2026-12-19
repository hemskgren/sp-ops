# Operational safety

## Local target validation

The validation play runs on the controller. It checks the external inventory
and shows the exact host or group selected. Both supported entry points
start Ansible in a private temporary directory with fixed configuration and
an explicit environment. The outer play uses the built-in host-list inventory
for localhost and leaves inventory vars plugins disabled. The action loads
the inspected static YAML and inventory-relative variables from a temporary
copy. Invalid or inconsistent selections fail before SSH inspection.

The action compares controller hostnames and exact IPv4 and IPv6 interface
addresses with the intended destination. It rejects local connection
plugins, loopback and unspecified addresses, IPv4-mapped forms, unsafe
destinations and unresolved names. It checks every address returned by the
resolver, including mixed local and remote answers. A remote address on a
shared LAN or VPN can pass. Validation detects conflicting inline host
settings, duplicate effective host and port pairs and overlapping resolved
address and port pairs among selected hosts.

An installation can use an optional `ssh/config` file with literal OpenSSH
`Host`, `HostName`, `User`, `Port` and `AddressFamily` directives. The
action checks the file and calls `ssh -G` on a private copy. If the file is
absent it uses `ssh -G -F none` and does not inherit ambient SSH files. This
rules out uninspected routes, proxy commands, includes, executable match
clauses and arbitrary Ansible SSH arguments. To migrate a simple ambient
alias, put its permitted settings in the installation file or set the
effective host and port explicitly in the inventory.
[OpenSSH configuration](https://man.openbsd.org/ssh_config)

Validation performs DNS resolution through the controller's configured
resolver. It sends no SSH traffic or host probes. The result reflects the
controller interfaces and resolver view at validation time. Preflight reruns
the destination guard immediately before the native Ansible SSH connection.
It binds one inspected numeric address, including scope, user, port, address
family and a private copy of the inspected baseline and trust file. The
explicit profile, fixed arguments and cleared Ansible environment exclude
ambient SSH config, proxies, reused sessions and forwarding. The base role
uses the native SSH transport with the same route and trust snapshot, and
revalidates immediately before each module connection. It uses pipelining
and Ansible's explicit `piped` file-transfer method. Transfers use the same
guarded SSH command path and revalidation, with standard Ansible temporary
files and privileged installation. SFTP and SCP remain excluded. Successful
preflight is required within the same invocation. Bastions require separate
qualification.

Preflight's sudo check revalidates the destination before a fresh SSH
connection and uses the same trust snapshot and policy. Facts are collected
without escalation. Ansible prompts when interactive sudo is selected.
For unattended backup creation and storage, an explicitly selected encrypted
host-specific Vault file is unlocked by a private systemd credential. The
password stays in memory and is passed through Ansible's sudo plugin. The
check runs only `id -u` as root and ignores sudo timestamps. Vault input is
kept separate from inventory and the credential tasks suppress output.
See [daily scheduling](application-delivery.md#daily-scheduling).

## Trust and access

The prepared server already has working administrative SSH access. Before any
connection, use strict host key verification against the selected
installation's independently verified OpenSSH pins. The local trust check
uses the versioned profile to inspect the exact numeric route and pin scope.
Unknown or changed keys stop preflight. Replacement requires
independent verification. [Trust workflow](ssh-trust.md) ·
[Client cryptographic baseline](ssh-cryptography.md)

Use per-installation Vault credentials only where secrets are needed. Restrict
file permissions, suppress logs and diffs for sensitive tasks, avoid persistent
facts and keep diagnostics external. Store offline signing keys separately.

## Changes with lockout risk

Require a tested recovery route and explicit acknowledgement for the risky
operation. Preserve working access until a fresh independent session proves the
replacement works. Validate effective SSH policy and management firewall access
before tightening controls. Preserve prior configuration, operate serially and
stop on failure. Verify effective exposure from an approved independent client.
Avoid automatic reboots, account removal and blanket firewall resets. Routine
safe checks should require no repeated confirmations.
