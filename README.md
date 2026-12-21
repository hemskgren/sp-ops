# SP-OPS

SP-OPS is a generic infrastructure automation project for operators managing
independent installations over SSH. It uses Ansible Core, a thin Make interface
and a project-local Python environment managed by uv.

**Current scope — local configuration and SSH trust validation, read-only
host preflight, and opt-in base, time, host DNS caching, security updates
host logging, firewall and Docker provisioning.**
Ubuntu 26.04.1 LTS amd64 is the initial managed platform. Base provisioning
and normal host DNS caching have been verified on lab installations.

## Try the local checks

From the checkout with Git, GNU Make, uv and Python 3.14 available, run

```sh
make help
make setup
make lint
make test
```

Setup synchronizes the local environment from `uv.lock`. Installation needs
an accessible index or populated cache. The checks use synthetic files only.
No SSH credentials, target selection or operational directories are needed.

Use `make validate ENV=lab INSTALLATION=example-a TARGET=node-01` to check a
selected external installation without connecting to it.
[Getting started and native Ansible commands](docs/getting-started.md) ·
[Configuration and examples](docs/configuration.md)
Keep live inventories, trust records, credentials and logs outside this clone.
Run [host preflight](docs/getting-started.md#inspect-a-prepared-host) only
after approving an inspection of the selected host.
Review [base provisioning](docs/base-provisioning.md) before approving any
package change.
Review the [Chrony source staging workflow](docs/time-synchronization.md)
before approving a time policy change.
Review [host DNS caching](docs/dns-caching.md) before approving resolver policy.
Review [security updates and host logging](docs/updates-logging.md) before approving those policies.
Review [host firewall and Docker](docs/docker-firewall.md) before approving container infrastructure.
Review [application source and certificate delivery](docs/application-delivery.md) before approving application delivery.
Review [application database and broker backup](docs/application-delivery.md#application-database-and-broker-backup) before approving backup downtime or restoration.

## Guide

- [Architecture and decisions](docs/architecture.md)
- [Updating and compatibility](docs/updating.md)
- [Operational safety](docs/security.md) and [private reporting](SECURITY.md)
- [Testing and evidence](docs/testing.md) and [troubleshooting](docs/troubleshooting.md)
- [Contributing](CONTRIBUTING.md) and [changes](CHANGELOG.md)

SP-OPS is licensed under [Apache-2.0](LICENSE). Dependencies retain their own licenses.
