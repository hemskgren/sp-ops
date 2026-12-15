# ADR-0002 · External operational state

**Accepted.** A public checkout must be replaceable without losing access or
configuration. Keep real inventory, policies, installation trust, optional
encrypted secrets, logs and recovery material externally. Use a separate
credential boundary for each installation. Store SSH private keys separately.

Ignoring live inventory inside the clone would still expose it to checkout
deletion and accidental staging. External state requires independent protection.
Before production use, demonstrate recovery of configuration and credential
access after loss of the control node.
