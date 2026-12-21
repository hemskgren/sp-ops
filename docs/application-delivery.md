# Application source and serving certificate delivery

The delivery capabilities select an application source version, initialize its
configuration, install an already issued serving certificate bundle and run
the application's reviewed deployment commands. Existing application tools
own initialization, build, startup and migration. SP-OPS preserves existing
configuration and certificates during deployment and does not change host
firewall policy or issue certificates.

## Explicit application identity and source selection

Add the optional capability flags to the selected external installation's
`inventory/group_vars/all.yml` when approving these operations.

```yaml
sp_ops_capabilities:
  git: true
  application_checkout: true
  application_initialize: true
  application_certificates: true
  application_deploy: true
```

If Git is absent, apply the independently selected `git` capability first.
It previews the Ubuntu package transaction, accepts the qualified Git package
and required `git-man` and `liberror-perl` dependencies, and rejects unrelated
installs, upgrades and removals. Repeat apply verifies the installed package
and executable without forcing upgrades.

In that external installation directory, create `application.yml` as literal
data. This layout selects one application per installation. The kind, Hub ID,
deployment instance and inventory alias remain independent. Select a directory
under `/srv`, owned by the inspected SSH user. The parent must be an existing
root-owned directory without group or other write access. Application instances
may share one checkout when the application's documented deployment model
supports it and all selections agree on the repository, exact commit and any
shared configuration. Keep each instance's identity, configuration, certificate
paths and persistent data distinct. Use separate checkout directories for
independent versions or editions, and coordinate upgrades of shared checkouts.
A full reviewed Git commit is required; when selecting a tag also record its
approved commit so a moved tag cannot silently change the version.

```yaml
kind: local
hub_id: example-hub
instance: example-instance
target: node-01
repository: https://example.test/owner/application.git
checkout: /srv/example-instance
version:
  commit: '1234567890123456789012345678901234567890'
  # tag: v1.0.0
```

The repository must be accessible using HTTPS without embedding credentials
in the URL. The target must match the explicitly selected host alias. Git is
run as the guarded SSH user; no Docker group grant or agent forwarding is
required. The first apply clones without checkout, then selects the exact
commit. Git clone, fetch and checkout use umask `022` so the dedicated
checkout's Git metadata satisfies the same permissions required by later
application roles. Git inspection disables optional index refresh writes.
For a source-only checkout, Ansible removes group and other write access
recursively, including permissions inherited by older clones. Once runtime
files exist, recursive permission changes are skipped to preserve them.
The checkout role uses the same verification as subsequent delivery operations,
including after selecting a new revision. Repeat selection is unchanged when
the revision is already selected.
Subsequent selection fetches refs and tags when the desired revision changes;
the checkout refuses tracked modifications, wrong origins and conflicting
ignored files (`git checkout --no-overwrite-ignore`). Never use a destructive
Git clean or a hard reset as part of application upgrades. Review and back up
application state before selecting a version with database or layout changes.
This role changes the source tree only. Service changes and migration/rollback
compatibility require the application's own approved procedure.

## Application initialization and deployment commands

Extend `application.yml` with the approved application configuration and its
existing commands. The following is an illustrative application layout; use
the actual application's documented executable paths and arguments. The
primary configuration names the Hub ID key and the same value as `hub_id`.
The commands explicitly name `instance`. The application kind selects the
operator-approved procedure for a Local or Regional Hub, independently of
Hub ID and placement.

```yaml
deployment:
  hub_id_key: HUB_ID
  configuration:
    - path: deployments/example-instance/.env
      settings:
        HUB_ID: example-hub
        LAN_IP: '192.0.2.21'
        PROJECT_NAME: example-project
      initialize: [./scripts/initialize.sh, --target, example-instance, '192.0.2.21']
    - path: .env
      settings:
        EXAMPLE_ENABLED: 'true'
  commands:
    check: [./scripts/application-compose.sh, example-instance, check]
    preview: [./scripts/application-compose.sh, example-instance, --dry-run, up, -d, --build]
    apply: [./scripts/application-compose.sh, example-instance, up, -d, --build]
    status: [./scripts/application-compose.sh, example-instance, ps]
  health:
    - https://192.0.2.21:8443/health
```

Use literal non-secret string settings (quote numeric and boolean values); include only explicit
installation identity and approved configuration. Do not put credentials in
settings or command arguments. The existing initializer's generated secrets
stay in the remote mode-0600 `.env`. For an application whose documented
initialization is a privately prepared `.env` rather than a generator,
replace `initialize` with `source: initial.env`, identifying the mode-0600
file in the external SP-OPS installation. Prepare it using the application's
documented template and generate credentials only once. The source must have
the approved identity/settings. Additional non-secret settings files can be
created as needed; a standalone deployment can explicitly disable other
application targets using its root settings.

`application_initialize` is independently selected. The checkout and executable
paths are inspected once per operation. Existing settings are checked across
all declared files before writing and verified after initialization. The initializer or source
transfer runs only if the primary configuration is absent. Missing approved
non-secret settings may be appended, including when completing an interrupted
initialization; conflicting or duplicate settings stop with no replacement.
A complete repeated initialization reports zero changes. To explicitly change
existing non-secret configuration, list the desired literal values in
`settings` and name just those keys in `replace_settings` on the same file.
For example:

```yaml
settings:
  HUB_ID: example-hub
  PUBLIC_API_HOST: api.example.test
  PUBLIC_API_URL: https://api.example.test:8443
  PUBLIC_MQTT_HOST: mqtt.example.test
replace_settings: [PUBLIC_API_HOST, PUBLIC_API_URL, PUBLIC_MQTT_HOST]
```

Use the application's documented key names and explicit approved endpoint
values. Other settings, Hub ID and credentials are preserved. Duplicate
assignments are rejected. Preview and explicitly apply `application_initialize`,
then run the approved deployment operation if the application requires it
to consume the updated configuration.
Mode/ownership and
Git exclusion are checked. Configuration is never sourced as shell code.

`application_deploy` requires the existing Docker and firewall capabilities
and verifies the installed certificate bundle, selected source revision,
Hub identity and effective forwarding protections before execution. It runs
the explicit tracked executables using Ansible's `command` module, literal
argument lists and the approved working directory. The same wrapper and catalog
instance perform check, optional dry-run up, up -d --build and ps. If supplied,
preview and apply must name the same optional service set.
Destructive command flags are rejected. Commands execute in order, stopping
on failure. The command environment is cleared and Docker administration is
bound to the local Unix socket. There is no application-specific task or plugin loader.
Configuration/credential initialization is a separate capability and is never
run by deployment. HTTPS health URLs use the selected host's inspected IP or
remote loopback, the approved CA, no redirects and no proxy, requiring HTTP 200 and a JSON `status` of `ok`. The wrapper
check and any separate preview must confirm the selected target, role, Hub ID
and environment file before actual startup. Configuration hashes, certificate integrity and
forwarding guards are also checked after startup. No firewall
allowance or external exposure is implicitly granted. External connectivity
must be approved separately; confirm external IPv6 behavior before internet
exposure. Application check and preview can generate application metadata or
build images, so deployment check mode only inspects prerequisites and reports
intended operations. Apply runs the existing application's check before startup.
A separate `commands.preview` is optional when the reviewed pinned application
wrapper already runs and enforces the equivalent preflight and safe dry-run
inside its apply command. In that case explicitly omit the `preview` entry from
the installation's existing `commands` mapping after review. The remaining
commands and settings are unchanged. Existing declarations with `preview`
continue to execute it before apply. Keep the entry for wrappers that require
an independent preview. Review and approve command arguments, release migration
requirements and the service impact before applying an upgrade.

## Serving certificate upload

Prepare the approved files under `certificates/` in the same external SP-OPS
installation directory, mirroring their intended application-relative paths.
Use regular directory entries without symlinks or group/other write permissions.
Public anchor and leaf files contain only PEM certificates. Each serving key
contains exactly one unencrypted PEM key and has mode 0600. The source bundle
must be supplied by the approved certificate authority workflow. Do not copy
any signing keys, issuer state, passwords or credentials into the bundle.

Declare the precise file manifest in `certificates.yml`. This example uses a
single service. Additional services use their individual leaf/key pairs and
all required literal DNS/IP SANs. Optional `trust_copy` is an exact copy of the
approved public trust bundle already present in the source layout.

```yaml
trust: trust/ca.crt
services:
  - certificate: services/api/certs/api.crt
    key: services/api/certs/api.key
    trust_copy: services/api/certs/ca.crt
    endpoints:
      - api.example.test
      - 192.0.2.21
```

The controller checks name and IP SANs, key correspondence, anchor and chain
CA constraints, and OpenSSL server certificate verification with current time.
A serving key that matches any supplied CA key is rejected. All file bytes
are privately snapshotted for the guarded native Ansible copy; no private key
content is placed in inventory, logs or output. The checkout must already be
at the selected revision and repository. All destination paths must be ignored
by Git and every directory must be a regular operator-owned directory (or be
absent). Existing differing or unsafe files are refused before certificate
writes. Identical verified files are skipped. The upload uses restrictive key
permissions, public certificate mode
0644 and private newly created directories. Existing identical safe files are
unchanged. Replacement and renewal of running services need separate approval;
SP-OPS does not restart them merely because a file was delivered. Protect the
external source bundle independently.

## Operator commands

Run offline validation first. Then approve and run the selected check mode and
apply. Add `ASK_BECOME_PASS=1` in a terminal when interactive sudo is needed.

```sh
make validate ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=application_checkout,application_initialize,application_certificates,application_deploy
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=git CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=application_checkout CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=application_initialize CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=application_certificates CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=application_deploy CHECK=1
```

The native interface sets `SP_OPS_ENV`, `SP_OPS_INSTALLATION`, `SP_OPS_TARGET`
and `SP_OPS_CAPABILITIES`, then invokes `sh playbooks/validate-local.sh provision`
with `--check` or `--ask-become-pass`. Apply source checkout, initialization and certificate upload before deployment.
For later upgrades approve the new source commit and run checkout and deploy;
keep initialization and certificate transfer unselected unless separately
approved. First-install Git preview reports the intended selection without
cloning/fetching. Certificate preview validates the full local bundle and
inspects the remote checkout; absent directories are planned without writing
them. Apply verifies installed file hashes and ownership. Offline checks and
focused synthetic tests do not establish live deployment qualification.

## Application database and broker backup

OPS-004 separates `backup_create`, `backup_store` and `backup_restore`.
Enable and select each independently. The scope is the enabled application
SQLite databases and explicitly named persistent broker state files.
Certificates, private certificate keys, installation settings, firmware
artifacts, and other application files are outside this backup. A separately
managed external configuration backup remains necessary for controller loss
(issue #27).

Declare `backup.yml` beside `application.yml` in the external installation.
Use the actual Compose project labels, enabled services, logical named volumes
and exact database and broker state paths. Example (synthetic):

```yaml
target: node-01
project: example-project
services: [gateway, api, reports, monitor, broker]
writers: [api, reports, monitor, broker]
volumes:
  primary-data: [primary.db]
  reports-data: [reports.db]
  monitor-data: [monitor.db]
broker_state:
  broker-data: [messages.db, security.json, initialized]
logs:
  - runtime/gateway/logs
  - runtime/broker/logs
include_logs: false
source_retention: 1
storage_retention: 30
```

Declare every enabled database, including optional database-owning services
when selected. The broker map is optional for deployments without a broker.
Select only the broker's durable message persistence, authentication state and
any required initialization marker. Broker volumes may also contain staged
certificates, keys, generated configuration and temporary files. Those are
excluded by the exact file list. Other named volumes and bind-mounted files
are outside scope. Only selected volume identities, their consumers and
selected file paths are checked. The service list must match the running
Compose services. Declare the writers explicitly; they must match the
running containers with writable mounts of the selected volumes. A stopped
optional service is never started implicitly.
Optional logs are archived separately and are not restored into the
application. The initial workflow assumes ordinary Docker local volumes under
`/var/lib/docker` and SQLite. Other database backends or storage drivers need
separate qualification.

### Consistency, security and restore prerequisites

Approve a maintenance window, ensure there is no in-flight provisioning or
other mutating application operation, and confirm the exact installation and
recovery access. The backup stops only the declared writers cleanly through
standard Docker commands, captures the selected database and broker files,
then resumes those writers, even when capture fails. Other services remain
running. Capture is refused while any selected volume has a running writer.
A forced stop, unexpected running service or foreign selected-volume consumer
rejects the backup. If SSH or the operating system interrupts the run, inspect
and recover the exact project through its documented Compose start command
before retrying. Do not run concurrent deployments, maintenance or direct
Docker changes during either operation.

Declared SQLite databases and any associated journal/WAL sidecars are captured
together with the selected broker state while all writers are stopped. Shared
memory files are transient and excluded. After services resume, the archive
is checked against the exact declaration and `PRAGMA integrity_check` is run
on disposable database copies. Symlinks, hardlinks, special files, and unsafe
archive paths are refused for selected data. File contents, tokens and
credentials are never printed. Broker authentication state, databases and
optional logs can contain sensitive information; retain restrictive permissions.

The archive is standard `tar.gz`, with a versioned JSON manifest and
`SHA256SUMS`. The manifest records installation and application identity,
selected Git revision, captured container image IDs and revisions, selected
Compose volume labels and database/broker file declarations, UTC capture time,
and archive byte sizes/checksums. It supports ordinary `jq`/`sha256sum`
inspection without a catalog database. Retain the compatible source/image
revisions separately. Review mixed image builds before restoration.

Restore requires an already deployed, compatible and stopped application
with valid certificates, appropriate configuration, matching Compose volume
identities and no concurrent writers. The matching checkout must be present.
The archive is verified locally and after guarded transfer. All archive
paths and SQLite databases are checked before destination writes. Only the
selected database and broker files are replaced, retaining original data in
private temporary locations until verification succeeds. Old selected SQLite
sidecars absent from the archive are removed to prevent stale journal replay.
If replacement fails, the original selected files are restored where possible;
if rollback fails the private recovery files are retained for review. Numeric
ownership and permissions are preserved. Other volume files, installation
configuration, certificates, firmware artifacts and logs are untouched.
Restore does not create volumes or start services. Startup and independent
health/data checks require explicit approval. Do not connect a recovered copy
while another copy of the same identity can communicate with production.
The initial live qualification used an existing deployed lab instance.

### Operations, storage and reporting

Enable the relevant capability flags in `inventory/group_vars/all.yml` and
choose one new backup ID per capture. The default destination is the private
`backups/` directory within the selected external installation on the
controller. The application host stages the bundle under
`/var/lib/sp-ops/backups/<environment>/<installation>/<backup-id>/`. The
controller fetches the verified files over the existing guarded SSH piped
transport and atomically publishes a verified directory with mode `0700`
and files mode `0600`. Repeating a store accepts an identical verified bundle;
a different bundle with the same ID is refused. Capture never replaces an
existing ID. Successful verified storage applies retention: the default is one
source backup and 30 controller backups. Set `source_retention` and
`storage_retention` in `backup.yml` to override these positive integer counts.
Only complete, private, checksum-verified sets for the selected installation
and application are eligible. Retention protects the transferred backup and
keeps the most recently captured other verified sets up to the configured
count. Source backups without an identical retained controller copy are kept,
even above the configured count. Incomplete, corrupt, unrelated and unverified
sets are preserved for review. Failed creation, transfer or destination
verification does not prune previous backups. JSONL history is independent of
archive retention; successful or failed retention runs append records without
truncating earlier records. Check mode never prunes. Select and qualify recovery
objectives before unattended operation. The initial storage uses restricted access and SSH, no
additional archive encryption. Replace the storage/publish and retrieval
step for a future object store; the capture format and restore do not change.

```sh
make validate ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_create
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_create BACKUP_ID=20260101t020000z CHECK=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_create BACKUP_ID=20260101t020000z ASK_BECOME_PASS=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_store BACKUP_ID=20260101t020000z ASK_BECOME_PASS=1
make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_restore BACKUP_ID=20260101t020000z CHECK=1 ASK_BECOME_PASS=1
```

`CHECK=1` for capture inspects the project without stopping services.
Storage preview verifies the source without fetching. Restore preview
transfers the state archive into a private temporary directory, validates
integrity, destination prerequisites and contents, then removes the staging
directory without persistent application writes. Normal restore requires
specific approval. Native equivalents use the same selection environment,
`SP_OPS_BACKUP_ID`, and `sh playbooks/validate-local.sh provision` with
`--check` or `--ask-become-pass` where applicable.

Each normal operation writes a versioned JSONL record to `operations.jsonl`
in the host installation backup directory and/or controller backup directory.
The phase identifies host capture/source verification, storage publish or
verification, or host restore and controller restore outcome. Records include
`schema_version`, `operation`, `phase`, `environment`, `installation`,
`instance`, `backup_id`, UTC `timestamp`, `status`, `duration_seconds`,
`archive_size_bytes` (null if unavailable), `integrity_verified` and sanitized
`failure` (null on success). No archive contents, credentials or command
output are included. Check-mode operations do not append records. Connection
loss or an unsafe/unavailable report directory can prevent local reporting;
inspect the guarded run privately. Use `jq` on the JSONL stream or each
backup's `manifest.json`; no database or application-specific reader needed.

### Daily scheduling

After unattended SSH authentication and administrative authorization have
been separately qualified, the same Make operations may run from a standard
controller user systemd service and timer. Supply an approved external
configuration and an existing authorized Ed25519 key in the local SSH agent.
Keep the key passphrase protected. The `VAULT_BECOME=1` option is available
for backup creation and storage and is mutually exclusive with
`ASK_BECOME_PASS=1`. Native execution accepts `provision --vault-become`
with the same selection environment. The guarded launcher unlocks a
host-specific encrypted file at `credentials/<target>.vault.yml` inside the
selected external installation using the systemd `vault-password` credential.
The file contains only `ansible_become_password`. It is never loaded as
inventory or executed as a template. Restrict its permissions to `0600`.

For a new installation, create the credential directory with mode `0700`.
From the checkout, set `credential_dir` to that directory's absolute path
and `target` to the approved host alias. The following Bash commands create
the encrypted files without saving a plaintext password. Check that the
destination files do not already exist before running them.

```bash
umask 077
openssl rand -base64 48 | systemd-creds encrypt --user --name=vault-password \
  - "$credential_dir/vault-password.cred"
systemd-ask-password 'Managed host sudo password:' | \
  .venv/bin/python -c 'import json,sys; print(json.dumps({"ansible_become_password": sys.stdin.read().rstrip("\n")}))' | \
  .venv/bin/ansible-vault encrypt --vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$credential_dir/vault-password.cred" -) \
  --output "$credential_dir/$target.vault.yml" -
chmod 600 "$credential_dir/$target.vault.yml" "$credential_dir/vault-password.cred"
```

To verify that the existing encrypted pair can be unlocked without displaying
its contents, run from the checkout in Bash with the same `credential_dir`
and `target` selections:

```bash
.venv/bin/ansible-vault view --vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$credential_dir/vault-password.cred" -) \
  "$credential_dir/$target.vault.yml" >/dev/null
```

The random Vault password and the managed host sudo password are separate
from the SSH private-key passphrase. The systemd encrypted credential contains
the Vault unlock password. Ansible decrypts the host Vault file in memory and
supplies its sudo password through the normal become plugin. The SSH agent
handles key authentication independently. Interactive provisioning uses
`ASK_BECOME_PASS=1` and needs no Vault unlock.

To edit the existing host sudo credential, pause its backup timer and wait
for any already-running backup to finish. Use a private terminal and an editor
configured to avoid plaintext backups, swap and history:

```bash
.venv/bin/ansible-vault edit --vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$credential_dir/vault-password.cred" -) \
  "$credential_dir/$target.vault.yml"
```

The editor temporarily shows the decrypted YAML. Keep only the
`ansible_become_password` field. If the host's sudo password changes through
its normal administration procedure, update this field. Verify the encrypted
file as above and retain mode `0600`. A Vault edit alone makes no host changes.

To rotate the Vault unlock password itself, keep the timer paused. Retain the
original encrypted files privately until the replacement pair is verified.
Create a new encrypted systemd credential and rekey a staged encrypted Vault
copy using native Ansible tooling:

```bash
umask 077
rotation_dir=$(mktemp -d "$credential_dir/.rekey.XXXXXXXX")
cp "$credential_dir/$target.vault.yml" "$rotation_dir/$target.vault.yml"
openssl rand -base64 48 | systemd-creds encrypt --user --name=vault-password \
  - "$rotation_dir/vault-password.cred"
.venv/bin/ansible-vault rekey --vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$credential_dir/vault-password.cred" -) \
  --new-vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$rotation_dir/vault-password.cred" -) \
  "$rotation_dir/$target.vault.yml"
.venv/bin/ansible-vault view --vault-password-file \
  <(systemd-creds decrypt --user --name=vault-password "$rotation_dir/vault-password.cred" -) \
  "$rotation_dir/$target.vault.yml" >/dev/null
```

Only after all commands succeed, preserve the old encrypted pair in a private
recovery location and replace both original files with their staged counterparts
at the same paths, mode `0600`. If an installation has other host Vault files
using that unlock password, rekey and verify each before replacing the
credential. The service reads the new credential at its next start. Resume
its timer after the new pair is verified and qualify a scheduled backup only
with the required downtime approval.

The following is an illustrative operator-managed service. Substitute the
actual absolute checkout and encrypted credential paths and installation
selection. Keep the service and timer outside the automation checkout.

```ini
[Unit]
Description=Capture and store one application backup
[Service]
Type=oneshot
WorkingDirectory=/path/to/sp-ops
UMask=0077
LoadCredentialEncrypted=vault-password:/path/to/credentials/vault-password.cred
ExecStart=/bin/sh -ec 'id=$$(date -u +%%Y%%m%%dt%%H%%M%%Sz); make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_create BACKUP_ID="$$id" VAULT_BECOME=1; make provision ENV=lab INSTALLATION=example-a TARGET=node-01 CAPABILITIES=backup_store BACKUP_ID="$$id" VAULT_BECOME=1'
```

The matching `sp-ops-backup.timer` can use:

```ini
[Timer]
OnCalendar=*-*-* 02:00:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
```

Approve the daily downtime and retention plan before enabling the timer.
After login or reboot, select and unlock the existing agent as described in
[SSH trust](ssh-trust.md#reuse-the-administrator-key). For the GCR agent,
export `SSH_AUTH_SOCK="/run/user/$(id -u)/gcr/ssh"` in the controller shell.
Once `ssh-add -l` lists the approved identity, run
`systemctl --user import-environment SSH_AUTH_SOCK` to make its socket
available to the user service. Repeat after reboot or agent replacement. The
user manager must be running; a persistent timer may attempt a missed run before the key is unlocked. Investigate service
failure using `systemctl --user status` and the private journal, then start the
service after correcting authentication. Missing agent, Vault credential,
or sudo access must fail before backup writes. Use `systemctl --user
daemon-reload`, manually start the service to qualify it, then enable the
timer with `systemctl --user enable --now sp-ops-backup.timer`.
The encrypted systemd credential is scoped to the controller user and machine;
maintain a separate operator-controlled recovery method for Vault unlocking.
Controller-local applications are outside the guarded managed-host path;
the control node exclusion remains enforced. SP-OPS does not install or
enable timers automatically.

### Initial live qualification and limits

A guarded capture and transfer on a lab installation verified two enabled
SQLite databases and three persistent MQTT broker files, the SHA-256 receipt,
JSON manifest, restricted archive permissions and JSONL reporting. Declared
writers resumed, and the application returned healthy. Certificate material,
installation configuration and other excluded data were absent from the archive.
Restore into the existing stopped deployment verified all five files against
the archived hashes, checked both databases with `PRAGMA integrity_check`,
and preserved the deployment configuration, credentials and certificates.
All six enabled services became healthy; independent HTTPS and MQTT TLS
checks passed. Host restore processing took approximately two seconds, with
roughly five minutes of service interruption including operator prompts.

A controller user service completed unattended capture and verified storage
in approximately 66 seconds, using native Vault decryption, the existing
SSH agent and password-protected sudo. Source retention removed one verified
older set, while the two controller copies remained. Synthetic tests exercise
retention above the storage limit, missing SSH agent, incorrect Vault unlock
and incorrect sudo password. A daily timer was enabled; its first calendar
trigger and post-reboot behavior remain to be qualified. The user manager
must be active and the SSH key loaded. The intended daily schedule is a
24-hour backup interval; missed runs, recovery time and retention need to be
assessed against installation-specific recovery objectives.

Recovery from total host loss on a fresh deployment remains to be verified.
The application wrapper rejected a clean deployment preview when a stopped
broker dependency was reported as exited; the existing deployment and
original state were recovered before the successful state restore.
Optional log backup, optional additional databases, independent off-site
storage, and controller-loss recovery of external configuration and trust
remain separate qualification items. The latter is tracked in issue #27.
