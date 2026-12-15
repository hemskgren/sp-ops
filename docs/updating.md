# Updating the automation

Keep all authoritative configuration outside the clone. After an approved
Git update, run `make setup`, `make lint` and `make test`. Setup uses
`uv sync --locked`. A stale lockfile stops setup so that the dependency
change can be reviewed. Review the change log before selecting any operation.

Update the checkout with `git pull --ff-only`, synchronize dependencies and
rerun `make validate` for the installation and targets you intend to use. The
update preserves external configuration and local ignored settings. A new
capability remains disabled when it is absent from the installation policy.
[Running validation](getting-started.md#validate-an-installation)

For a deliberate dependency update, review the changes to `pyproject.toml`
and `uv.lock` together. [Requalify the toolchain](testing.md) before adoption.
When external collections are introduced, install exact versions into a fresh
project-local directory and replace the old set only after successful checks.

Version configuration independently with an integer schema. New optional
settings have compatible defaults and new capabilities start disabled. Announce
renames with a compatibility period. Reject removed keys and incompatible
schemas locally with migration guidance. Neither Git updates nor setup may
rewrite operator data. Any migration needs a separate preview, recoverable
backup, explicit invocation and validation.

The local update test compares external fixture files byte for byte across
a fast-forward and a replacement clone. It validates the same installation
before and after and checks that a newly available capability stays disabled.
