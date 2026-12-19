"""Offline regression checks for public examples and checkout hygiene."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "inventories" / "examples"


@pytest.mark.parametrize(
    "name,installation,nodes",
    [
        ("single-host", "example-a", ["node-01"]),
        ("multi-host", "example-b", ["node-01", "node-02"]),
    ],
)
def test_example_inventory(name, installation, nodes):
    directory = EXAMPLES / name
    inventory = yaml.safe_load((directory / "hosts.yml").read_text())
    settings = yaml.safe_load((directory / "group_vars/all.yml").read_text())
    groups = inventory["all"]["children"]
    assert groups["managed_hosts"]["hosts"] == {
        node: {"ansible_host": f"{node}.example.invalid"} for node in nodes
    }
    assert settings["sp_ops_installation"] == installation
    assert settings["sp_ops_environment"] == "lab"
    assert settings["sp_ops_schema_version"] == 1
    if name == "single-host":
        assert "sp_ops_capabilities" not in settings
    else:
        assert groups["service_hosts"]["hosts"] == {"node-02": None}
        assert settings["sp_ops_capabilities"] == {"base": True, "docker": False}

    # Check the effective inventory, including inventory-relative group_vars.
    command = Path(sys.executable).with_name("ansible-inventory")
    output = subprocess.check_output(
        [command, "-i", directory / "hosts.yml", "--list"], text=True
    )
    effective = json.loads(output)
    assert sorted(effective["managed_hosts"]["hosts"]) == nodes
    if name == "multi-host":
        assert effective["service_hosts"]["hosts"] == ["node-02"]
    else:
        assert "service_hosts" not in effective
    assert effective["_meta"]["hostvars"] == {
        node: {**settings, "ansible_host": f"{node}.example.invalid"} for node in nodes
    }


def test_git_exclusions(tmp_path, monkeypatch):
    # Exercise the checked-in rules without using the operator's Git index.
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    shutil.copy(ROOT / ".gitignore", tmp_path)
    subprocess.run(["git", "init", "-q", "--template="], cwd=tmp_path, check=True)
    private = [
        ".env", ".env.local", ".venv/bin/python", ".ansible/cache/result",
        "hosts.yml", "inventory.ini", "inventories/examples/live/hosts.yml",
        "environments/lab/inventory/hosts.yml", "inventories/live/hosts.yml",
        "group_vars/all.yml", "host_vars/node.yml", "secrets/data.yml",
        "ssh/known_hosts", "id_ed25519", "signing.key", "identity.pem",
        ".vault_pass", "vault.yml", "node-01.vault.yml", "vault-password.cred",
        "credentials/data.yml", "backups/export", "logs/run.log",
    ]
    public = [".env.example", "uv.lock", "requirements.yml"] + [
        str(path.relative_to(ROOT)) for path in EXAMPLES.rglob("*.yml")
    ]
    result = subprocess.run(
        ["git", "-c", "core.excludesFile=/dev/null", "check-ignore", "--stdin"],
        cwd=tmp_path, input="\n".join(private + public) + "\n",
        text=True, capture_output=True, check=True,
    )
    assert result.stdout.splitlines() == private
