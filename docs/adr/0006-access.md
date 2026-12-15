# ADR-0006 · SSH trust and administrative access

**Accepted.** The operator or infrastructure provider supplies an installed,
reachable server with a working administrative account and SSH access.
Server creation, account setup, key generation and key distribution are
outside SP-OPS. This boundary is independent of the provider. Require
independent host identity verification and strict per-installation trust.
Automatic acceptance on first contact would let the connection under test
establish its own identity. Use the standard OpenSSH `known_hosts` format. The operator
registers independently verified public keys and decides when to replace them.
[Trust workflow](../ssh-trust.md) · [Client baseline](../ssh-cryptography.md)

Apply the [control-node exclusions](../security.md) before any connection.
An alias or LAN address can lead back to the operator's machine. Keep working
access until independent reconnection succeeds. This requires a separate
recovery route before any change that could lock out administrators.
