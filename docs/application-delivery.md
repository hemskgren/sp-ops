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
data. This initial layout selects one application per installation. The kind,
Hub ID, deployment instance and inventory alias remain independent. Choose a
unique, dedicated directory under `/srv`, owned by the inspected SSH user.
The parent must be an existing root-owned, non-writable directory for other
users. A full reviewed Git commit is required; when selecting a tag also
record its approved commit so a moved tag cannot silently change the version.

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
commit. Repeat selection is unchanged when the revision is already selected.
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

`application_initialize` is independently selected. Existing settings are
checked across all declared files before writing. The initializer or source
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
argument lists and the approved working directory. The same wrapper and catalog instance perform check, dry-run up, up -d --build
and ps. Preview and actual apply must name the same optional service set.
Destructive command flags are rejected. Commands execute in order, stopping
on failure. The command environment is cleared and Docker administration is
bound to the local Unix socket. There is no application-specific task or plugin loader.
Configuration/credential initialization is a separate capability and is never
run by deployment. HTTPS health URLs use the selected host's inspected IP or
remote loopback, the approved CA, no redirects and no proxy, requiring HTTP 200 and a JSON `status` of `ok`. The wrapper
check and preview must confirm the selected target, role, Hub ID and environment
file before actual startup. Configuration hashes, certificate integrity and
forwarding guards are also checked after startup. No firewall
allowance or external exposure is implicitly granted. External connectivity
must be approved separately; confirm external IPv6 behavior before internet
exposure. Application check and preview can generate application metadata or
build images, so deployment check mode only inspects prerequisites and reports
intended operations. Apply runs the existing application's check and preview
before startup. Review and approve command arguments, release migration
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
writes. The upload uses restrictive key permissions, public certificate mode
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
