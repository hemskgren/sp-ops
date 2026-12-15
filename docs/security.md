# Operational safety

These are design requirements for future host operations. No connection or
enforcement code ships in the foundation.

## Before opening any connection

Require an explicit environment, installation and named inventory host or
group. Reject identity mismatches, missing or empty selections, unrestricted
patterns, unknown members and conflicting aliases. Show the resolved hosts.
Use the same essential checks in the native playbook path and through Make.

Reject local connection plugins, implicit local targets, localhost, loopback,
unspecified addresses and the control node's short and fully qualified names.
Check inventory aliases, effective SSH destinations and every resolved IPv4
and IPv6 address against all control-node interface addresses, including LAN,
VPN and secondary addresses. Reject mixed local and remote answers, ambiguous
destinations and unresolved identities. Ensure the checked destination matches
the actual connection even when SSH aliases or overrides are present. Fail
closed if that cannot be established.

## Trust and access

Use strict SSH host key checking with a separate trust store per installation.
Compare a candidate fingerprint with an independently authenticated source
before approving registration. Stop on unknown or changed keys. Reverify a
replacement separately. Preserve trusted entries across runs. Allow sudo via
approved passwordless access or interactive privilege prompts.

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
