# ADR-0008 · Configuration compatibility

**Accepted.** Use a small integer schema version independent of automation
releases. Keep additions optional and document deprecations. Reject unsupported
schemas locally with a migration path before allowing remote execution.

Coupling every update to an automatic data rewrite would undermine disposable
clones and rollback. Make migrations separate, previewable and recoverable.
Test old configuration against updates and replacement clones and verify that
the original files remain unchanged.
