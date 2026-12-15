# Troubleshooting the foundation

| Symptom | Safe next step |
| --- | --- |
| No matching interpreter | Check `uv python list --only-installed` for Python 3.14. Select an available compatible interpreter on the control machine. |
| Package download fails | Check index access or cache availability and rerun `make setup`. |
| Lockfile missing or stale | Confirm `pyproject.toml` and `uv.lock` come from the same revision. Review intentional dependency changes separately. |
| Missing tool or Python module | Run `make setup` from the checkout root, then `uv pip check`. |
| Empty inventory graph | Check the example path and YAML warnings. Stop before any connection. |
| Unexpected operational file in a diff | Stop publication. Remove the file from the proposed changes, preserve it externally and follow the [security policy](../SECURITY.md). |

Never solve a setup failure by redirecting automation to the control node,
weakening SSH trust or adding production credentials.
