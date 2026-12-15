# ADR-0006 · SSH trust and administrative access

**Accepted.** Start from existing SSH and administrative access. Require
independent host identity verification and strict per-installation trust.
Automatic acceptance on first contact would let the connection under test
establish its own identity. Register trusted keys once and stop on changes.

Apply the [control-node exclusions](../security.md) before any connection.
An alias or LAN address can lead back to the operator's machine. Keep working
access until independent reconnection succeeds. This requires a separate
recovery route before any change that could lock out administrators.
