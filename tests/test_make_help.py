"""Check operator usage and early rejection without launching Ansible."""

import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SELECTION = ["ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"]
VARIABLES = ("ENV", "INSTALLATION", "TARGET", "CAPABILITIES", "CHECK",
             "ASK_BECOME_PASS", "TIME_ACTION")


def run_make(*args):
    env = {key: value for key, value in os.environ.items() if key not in VARIABLES}
    return subprocess.run(
        ["make", *args], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
        text=True, capture_output=True, timeout=5,
    )


def test_default_make_displays_help():
    default = run_make()
    explicit = run_make("help")
    assert default.returncode == explicit.returncode == 0
    assert default.stdout == explicit.stdout
    assert "make provision ENV=lab INSTALLATION=example-a TARGET=node-01" in default.stdout
    assert "make qualify-dns" in default.stdout


@pytest.mark.parametrize("target", [
    "validate", "validate-ssh", "preflight", "preflight-interactive",
    "provision", "qualify-dns",
])
def test_missing_selection_displays_relevant_usage(target):
    result = run_make(target)
    assert result.returncode == 2
    output = result.stdout + result.stderr
    assert f"Usage: make {target} " in output
    assert f"Example: make {target} ENV=lab INSTALLATION=example-a TARGET=node-01" in output
    assert "validate-local.sh" not in output


@pytest.mark.parametrize(("target", "options", "message"), [
    ("validate", ["CHECK=1"], "provision options"),
    ("preflight", ["CAPABILITIES=base"], "does not accept CAPABILITIES"),
    ("provision", ["CAPABILITIES=base", "CHECK=2"], "accept only 0 or 1"),
    ("provision", ["CAPABILITIES=base", "TIME_ACTION=activate"], "TIME_ACTION accepts"),
    ("provision", ["CAPABILITIES=time_sync", "TIME_ACTION=unknown"], "TIME_ACTION accepts"),
    ("qualify-dns", ["CAPABILITIES=dns_caching"], "requires ASK_BECOME_PASS=1"),
])
def test_unsupported_options_are_rejected_before_launch(target, options, message):
    result = run_make(target, *SELECTION, *options)
    assert result.returncode == 2
    output = result.stdout + result.stderr
    assert message in output
    assert "validate-local.sh" not in output
