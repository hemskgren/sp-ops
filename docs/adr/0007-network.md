# ADR-0007 · Host and container traffic policy

**Accepted direction, pending qualification.** Plan UFW for ordinary host
ingress and preserve Docker-managed networking. Treat forwarded container
traffic as a separate exposure decision. Start with the Docker iptables
backend as a qualification candidate. Detect backend conflicts and stop
on unqualified combinations.

A host firewall status check alone cannot prove effective reachability.
Default to no external container publication. Require explicit publication
policy and external tests for management access, intended and unexpected
ports, both IP families and persistence through reloads and restarts.
Preserve unrelated rules. No firewall or container support is asserted here.
