# ADR-0003 · Independent identities and placement

**Accepted.** Separate environment, installation, host, hub, component, instance
and placement. Keep application edition and deployment rules in application
configuration. Use stable host aliases and ordinary groups for host work.

Encoding components in host identities would tie scaling and relocation to
inventory renames. Explicit placement lets a logical hub span multiple hosts.
Defer deployment schemas until application behavior can be qualified.
