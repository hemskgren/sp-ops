# ADR-0001 · Native Ansible and Make

**Accepted.** Operators need repeatable administration without a permanent
management service. Use Ansible Core over SSH, standard YAML inventory,
built-in modules and assertions. Make provides shortcuts with documented
native equivalents. Keep critical checks in the execution path.

A custom CLI would add another configuration and validation surface. An
always-on controller would add a runtime dependency. With on-demand execution,
each control environment must carry its own tools and operators must initiate
checks for drift.
