# Architecture

The control node runs Ansible on demand. A disposable clone supplies automation
and local tooling. One external installation supplies settings and trust.
The operator chooses the operation and targets. Managed services must continue
independently when the control node, Git hosting or CI is unavailable.

The starting point is an existing host with reachable SSH, independently
verifiable host identity and administrative privileges. Initial preflight will
also require compatible Python and diagnose its absence. Future explicit
bootstrap should remove that extra entry requirement. Machine creation and
application delivery are beyond the initial two milestones.

## Resource boundaries

An environment groups installations by policy. Each installation owns an
inventory and trust boundary. A host has a stable identity within it. A logical
hub may span hosts. An application owns edition selection, components and
instances. Placement associates an instance with a host.

For example, one hub could place two web instances on separate hosts and a
consumer on a third. Relocation changes placement while preserving host and
instance identities. Application data ownership, concurrency and capacity need
separate qualification before scaling. Basic infrastructure requires no hub
or placement configuration.

## Accepted decisions

The decisions below set direction. [Evidence states](testing.md#evidence-vocabulary)
describe implementation and qualification separately.

1. [Native Ansible and Make](adr/0001-automation.md)
2. [External operational state](adr/0002-external-state.md)
3. [Independent identities and placement](adr/0003-identities.md)
4. [Capability selection](adr/0004-capabilities.md)
5. [Local dependencies](adr/0005-dependencies.md)
6. [SSH trust and administrative access](adr/0006-access.md)
7. [Host and container traffic policy](adr/0007-network.md)
8. [Configuration compatibility](adr/0008-compatibility.md)
