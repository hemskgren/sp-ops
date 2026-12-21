# SSH trust for a prepared server

SP-OPS starts with a server that already has working administrative SSH
access. The operator or provider creates the VM, installs the OS, makes
the network reachable, creates the administrator, installs the
administrator's public key and verifies the server's SSH host key through
an independent channel. The same workflow applies to local virtualization,
EC2 and other providers. Infrastructure provisioning through Terraform
belongs to a separate project phase.

## Register an independently verified host key

1. Run the existing configuration check to obtain the effective SSH host
   and port for the selected installation. Use the lowercase name without
   a trailing dot on port 22, or `[host]:port` on any other port.
   Use the effective SSH destination even when the inventory alias differs.
2. Obtain the server's Ed25519 **public** host key and verify its SHA-256
   fingerprint through a trusted channel, such as a provider's authenticated
   console or the administrator who prepared the server. Compare it with
   the local public key using `ssh-keygen -l -E sha256 -f server-host-key.pub`.
   A key presented by the network endpoint alone establishes no trust.
3. Put the verified public key in the selected installation's
   `ssh/known_hosts`. Use the usual OpenSSH line format with one endpoint
   per line, followed by the key type and public key. An individually
   hashed OpenSSH entry is also accepted. Keep the installation directories
   and trust file writable only by their owner.

For example, after verifying the fingerprint, append the public key for an
endpoint on port 2222. Set `installation_dir` to the selected external
installation directory first.

```sh
umask 077
mkdir -p "$installation_dir/ssh"
read -r key_type key_blob comment < server-host-key.pub
test "$key_type" = ssh-ed25519 &&
  printf '%s %s %s\n' '[server.example.invalid]:2222' "$key_type" "$key_blob" \
    >> "$installation_dir/ssh/known_hosts"
```

OpenSSH's `ssh-keygen -F '[server.example.invalid]:2222' -f known_hosts`
can find literal and hashed entries. SP-OPS v1 checks individual pins and
rejects matching wildcard, marker and non-Ed25519 entries. The installation
trust file is used separately from user and system trust files.
[OpenSSH known-hosts and host authentication](https://man.openbsd.org/ssh.1) ·
[OpenSSH key tooling](https://man.openbsd.org/ssh-keygen.1)

## Check the policy locally

```sh
make validate-ssh ENV=lab INSTALLATION=example-a TARGET=node-01
```

The native launcher accepts `SP_OPS_VALIDATE_SSH=1` with the usual selection
variables. Both forms run the existing inventory and controller-exclusion
checks first. They find pins with `ssh-keygen` and inspect the client profile
with `ssh -G` using the checked numeric address, SSH user, port, address
family and explicit trust file. A successful result lists SHA-256 fingerprints
from the selected local trust file. It establishes local readiness. Actual
key presentation, login and algorithm negotiation are checked in Phase 1C.2.
The existing `make validate` remains available for a configuration check
before registration.

## Reuse the administrator key

Use an existing Ed25519 key if the prepared account already accepts it.
Use `ssh-add -l -E sha256` to list the keys available through your agent
and `ssh-keygen -l -E sha256 -f /path/to/administrator-key.pub` to identify
the public key. If needed, load the existing private key locally with
`ssh-add /path/to/administrator-key`. Where many agent identities are
available, use a dedicated agent session with only the required key loaded.
If the public key is missing on the server, have the operator install it
through their established console or access workflow.

Preflight uses the normal OpenSSH default identity files and inherits
`SSH_AUTH_SOCK` for local authentication. Host-specific settings in a
personal SSH config are outside the guarded transport. Keep private keys
outside the checkout and never transfer them to the host. See
[host preflight](getting-started.md#inspect-a-prepared-host).

Run `ssh-add -l` in the same terminal that will run Make. A new SSH shell
or tmux window may lack the existing agent environment. On a controller
using the existing GCR user SSH agent, after login or reboot check the socket
and explicitly select it in that shell:

```sh
systemctl --user status gcr-ssh-agent.socket gcr-ssh-agent.service
export SSH_AUTH_SOCK="/run/user/$(id -u)/gcr/ssh"
ssh-add -l -E sha256
```

If the approved key is absent, load it with `ssh-add ~/.ssh/id_ed25519_sp_ops`
and enter its private-key passphrase when prompted. Compare the listed
fingerprint with `ssh-keygen -l -E sha256 -f ~/.ssh/id_ed25519_sp_ops.pub`.
For a new dedicated administrator key, use Ed25519 and 100 KDF rounds
(`ssh-keygen -t ed25519 -a 100`) and set an operator-entered passphrase. Keep the private key at mode `0600`. To change its passphrase,
use `ssh-keygen -p -a 100 -f ~/.ssh/id_ed25519_sp_ops` and enter the old and
new passphrases privately. This preserves the public key. An already-loaded
agent identity may need to be removed and reloaded to verify the new passphrase.
GCR keyring passphrase caching depends on the operator's desktop settings;
verify the loaded identity after reboot before relying on scheduled backups.
If the controller has no existing agent, use `eval "$(ssh-agent -s)"` and load
the approved key. See [daily scheduling](application-delivery.md#daily-scheduling)
for the separate sudo credential and user service environment.

## Handle changed host keys

Treat an unknown key or mismatch as a stop condition on connection. When
replacement is expected, repeat the independent verification. Identify the
old pin using `ssh-keygen -F`, then replace the exact endpoint entry in the
selected installation file. `ssh-keygen -R` also handles hashed entries and
keeps a backup. Keep that backup private. Confirm the new fingerprint again
with local validation before attempting access.

Use the current reviewed [SSH cryptographic baseline](ssh-cryptography.md)
for client policy. Server-side changes and access-preserving hardening
belong to OPS-002.
