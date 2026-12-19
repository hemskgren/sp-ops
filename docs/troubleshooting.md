# Troubleshooting

| Symptom | Safe next step |
| --- | --- |
| No matching interpreter | Check `uv python list --only-installed` for Python 3.14. Select an available compatible interpreter on the control machine. |
| Package download fails | Check index access or cache availability and rerun `make setup`. |
| Lockfile missing or stale | Confirm `pyproject.toml` and `uv.lock` come from the same revision. Review intentional dependency changes separately. |
| Missing tool or Python module | Run `make setup` from the checkout root, then `uv pip check`. |
| Empty inventory graph | Check the example path and YAML warnings. Stop before any connection. |
| External configuration missing | Check `SP_OPS_LOCAL` or the default configuration root. Select the environment and installation directory explicitly. |
| Identity or schema mismatch | Match the directory names in `group_vars/all.yml` and use schema version 1 for the documented settings. |
| Unsafe path permissions | Move the files outside the checkout, remove write access for group and others, and replace symlinked inventory paths with regular files. |
| Unknown target or duplicate destination | Use one exact alias or group. Check conflicting host definitions, inventory ports and installation SSH aliases. |
| Local, unsafe or unresolved SSH destination | Check controller interface addresses with `ip -j address show`. Correct the inventory or SSH alias and resolve all DNS answers before retrying. |
| Unsupported SSH setting | Use the documented installation SSH directives. Remove proxies, includes and Ansible SSH argument overrides. |
| Missing or unusable host pin | Check the selected installation's `ssh/known_hosts` and the effective name and port. Register a separately verified Ed25519 public key. [Trust workflow](ssh-trust.md) |
| Client cannot apply SSH baseline v1 | Use the supported native OpenSSH build for the controller. Check supported algorithms with `ssh -Q kex` and review the [baseline](ssh-cryptography.md). |
| Administrator authentication fails | Run `ssh-add -l` in the same shell, including inside tmux. Ensure the prepared user's Ed25519 key is loaded in that agent. See [key reuse](ssh-trust.md#reuse-the-administrator-key). |
| Unexpected operational file in a diff | Stop publication. Remove the file from the proposed changes, preserve it externally and follow the [security policy](../SECURITY.md). |

Never solve a setup failure by redirecting automation to the control node,
weakening SSH trust or adding production credentials.
