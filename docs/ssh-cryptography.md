# SSH cryptographic baseline v1

The versioned [OpenSSH profile](../playbooks/ssh-baseline-v1.conf) is the
client policy. Ubuntu 26.04.1 LTS amd64 is the initial qualification platform.
Use the distribution's supported OpenSSH packages and security updates.
The Ubuntu 26.04 package family is based on OpenSSH 10.2p1. Local inspection
of 10.2p1 on this platform confirmed the listed algorithms in the client
and the native server's effective default KEX list. Installed versions and
negotiation on approved targets remain Phase 1C.2 checks.
[Ubuntu 26.04 LTS release notes](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/) ·
[Ubuntu OpenSSH packages](https://packages.ubuntu.com/en/resolute/ssh)

| Area | SP-OPS v1 policy |
| --- | --- |
| Key exchange | Require hybrid PQ KEX. Prefer `mlkem768x25519-sha256`, then allow `sntrup761x25519-sha512` and its OpenSSH variant `sntrup761x25519-sha512@openssh.com`. |
| Host and administrator authentication | Prefer Ed25519 when generating keys during operator pre-preparation. v1 accepts raw `ssh-ed25519` host keys and administrator public-key signatures. |
| Encryption | Allow the authenticated ciphers `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com`. |
| MAC | Configure `hmac-sha2-512-etm@openssh.com` and `hmac-sha2-256-etm@openssh.com` as the allowed separate MACs. v1 uses AEAD, which supplies integrity without a separate MAC. |
| Fingerprints and warnings | Use SHA-256 fingerprints. Keep `WarnWeakCrypto yes` and preserve OpenSSH warnings. |
| RSA | Compatibility is disabled in v1. Any later explicitly approved exception requires at least 3072-bit keys and `rsa-sha2-512` or `rsa-sha2-256` signatures. The `ssh-rsa` SHA-1 signature algorithm remains excluded. |

OpenSSH recommends hybrid post-quantum agreement and prefers ML-KEM on
current releases. Older qualified SNTRUP names support interoperability
without a classical-only fallback. RFC 9142 supplies earlier SSH KEX
guidance, and RFCs 10042 and 9941 specify the selected hybrid methods.
The profile narrows the upstream default KEX and cipher lists to enforce
these explicit requirements. It leaves unrelated OpenSSH defaults to the
supported distribution. An incompatible endpoint or local OpenSSH build
needs an operator-visible failure and a supported configuration.
[OpenSSH PQ guidance](https://www.openssh.org/pq.html) ·
[RFC 9142](https://www.rfc-editor.org/rfc/rfc9142) ·
[RFC 10042](https://www.rfc-editor.org/rfc/rfc10042) ·
[RFC 9941](https://www.rfc-editor.org/rfc/rfc9941) ·
[RFC 8332](https://www.rfc-editor.org/rfc/rfc8332)

The profile requires strict host key checking against only the selected
installation's pins. It disables trust updates, SSHFP trust, alternate
trust sources, connection reuse and password fallbacks. The controller
passes an inspected numeric destination and explicit known-hosts identity
to OpenSSH. See the [installation trust workflow](ssh-trust.md).

## Post-quantum authentication

Hybrid KEX protects session key establishment. Host and user signatures are
separate. Ed25519 authenticates both in baseline v1.

Upstream OpenSSH 10.4 introduced experimental ML-DSA-44/Ed25519 signatures
with a vendor-suffixed name. OpenSSH 10.6 enabled the unsuffixed
`ssh-mldsa44-ed25519`; earlier experimental keys may need regeneration.
The signature scheme is described in an IETF Internet-Draft. The Ubuntu
26.04.1 OpenSSH 10.2p1 client inspected for v1 did not advertise either
ML-DSA form. Hybrid authentication is therefore outside v1. Revisit it
when supported client and server packages, interoperable format and
operator key tooling can be qualified together. Keep the existing identity
and recovery path working during migration.
[OpenSSH release notes](https://www.openssh.org/releasenotes.html) ·
[SSH ML-DSA-44/Ed25519 draft](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/)

## Changes and qualification

Review the policy file, documentation and tests together when adjusting the
baseline. Check native algorithm support on the target OS before adopting a
new baseline. Host preflight reports native OpenSSH versions and the
algorithms actually negotiated. Live qualification requires an approved
prepared server.
OPS-002 owns server policy and access-preserving validation and recovery.
An SP-OPS update alone changes no managed host configuration.

Future compatibility exceptions require explicit approval, a narrow scope,
documented limitations and disabled-by-default configuration. Future
platforms, including Amazon Linux, must satisfy the same objectives with
their supported native OpenSSH and security policy mechanisms.
