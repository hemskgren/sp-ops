# Updating the automation

Keep all authoritative configuration outside the clone. After an approved
Git update, run `make setup`, `make lint` and `make test`. Setup uses
`uv sync --locked`. A stale lockfile stops setup so that the dependency
change can be reviewed. Review the change log before selecting any operation.

Once published, the intended update paths are a fast-forward Git update
(`git pull --ff-only`) or checkout of a reviewed release. Branch and release
policy is pending. Local installation validation is future work.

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

Before qualifying updates, compare external fixture files byte for byte before
and after updating and replacing a clone. Reattach the same fixtures, confirm
isolation and check that newly available capabilities stay inactive.
