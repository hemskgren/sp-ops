# ADR-0005 · Local dependencies

**Accepted.** Use uv, a checkout-local virtual environment and a reviewed
lockfile. Prefer Ansible built-ins and pin any necessary external collections
separately. Verify the complete combination of Python, Core, collections,
lint and test tools before adopting pins.

System installations can couple unrelated projects. Isolation makes clean
replacement possible but requires package availability or a suitable cache.
Use locked synchronization after qualification. Candidate versions are
development inputs and carry no compatibility commitment.
