"""Synthetic Phase 1B tests. No SSH connections or live inventories."""

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from playbooks.action_plugins import sp_ops_validate as validation

ROOT = Path(__file__).resolve().parents[1]
def write(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def synthetic_installation(root, environment="lab", installation="example-a", hosts=None):
    if hosts is None:
        hosts = {"node-01": {"ansible_host": "192.0.2.21"}}
    path = root
    path.mkdir(mode=0o700, exist_ok=True)
    for part in ("environments", environment, "installations", installation, "inventory"):
        path = path / part
        path.mkdir(mode=0o700, exist_ok=True)
    (path / "group_vars").mkdir(mode=0o700, exist_ok=True)
    groups = {"managed_hosts": {"hosts": hosts}}
    if len(hosts) > 1:
        groups["service_hosts"] = {"hosts": {"node-02": None}}
    write(path / "hosts.yml", yaml.safe_dump({"all": {"children": groups}}))
    write(path / "group_vars/all.yml", yaml.safe_dump({
        "sp_ops_schema_version": 1,
        "sp_ops_environment": environment,
        "sp_ops_installation": installation,
    }))
    return path


def take_snapshot(inventory, path, *, environment="lab", installation="example-a", requested=""):
    path.mkdir()
    return validation.snapshot_inventory(inventory, path, environment, installation, requested)


def playbook_env(scratch, external, target, *, environment="lab", installation="example-a"):
    return {
        **os.environ,
        "ANSIBLE_HOME": str(scratch / "ansible"),
        "ANSIBLE_CONFIG": str(write(scratch / "ansible.cfg", "")),
        "SP_OPS_LOCAL": str(external),
        "SP_OPS_ENV": environment,
        "SP_OPS_INSTALLATION": installation,
        "SP_OPS_TARGET": target,
        "SP_OPS_CAPABILITIES": "",
        "SP_OPS_VALIDATE_SSH": "",
    }


def native(checkout, env):
    return subprocess.run(
        ["/bin/sh", "playbooks/validate-local.sh"],
        cwd=checkout, env=env, text=True, capture_output=True, timeout=30,
    )


def test_discovery_priority_and_literal_dotenv(tmp_path, monkeypatch):
    checkout = tmp_path / "automation"
    checkout.mkdir()
    external = tmp_path / "external configuration"
    override = tmp_path / "override"
    default = tmp_path / "home"
    (default / "github").mkdir(parents=True)
    synthetic_installation(external)
    synthetic_installation(override, "other", "install")
    synthetic_installation(default / "github" / "sp-ops-local", "other", "install")
    monkeypatch.setenv("HOME", str(default))
    assert validation.external_installation("other", "install", "", checkout)[0].is_relative_to(default)
    config = write(checkout / ".env", f'SP_OPS_LOCAL="{external}" # literal path\n'
                   "SP_OPS_DEFAULT_ENV=lab\nSP_OPS_DEFAULT_INSTALLATION=example-a\n")
    selected, environment, installation = validation.external_installation("", "", "", checkout)
    assert selected.is_relative_to(external) and (environment, installation) == ("lab", "example-a")
    assert validation.external_installation("other", "install", str(override), checkout)[0].is_relative_to(override)
    marker = tmp_path / "executed"
    write(config, f'SP_OPS_LOCAL="$(touch {marker})"\n')
    assert validation.dot_env(config)["SP_OPS_LOCAL"] == f"$(touch {marker})"
    assert not marker.exists()


@pytest.mark.parametrize("line", [
    "SP_OPS_LOCAL='unclosed",
    "SP_OPS_LOCAL=/one\nSP_OPS_LOCAL=/two",
    "UNKNOWN=/one",
    "source /operator-file",
])
def test_bad_dotenv(tmp_path, line):
    with pytest.raises(validation.InvalidConfiguration, match=r"\.env line"):
        validation.dot_env(write(tmp_path / ".env", line))


@pytest.mark.parametrize(("environment", "installation", "setting", "message"), [
    ("../lab", "example-a", "external", "Select an environment"),
    ("lab", "../example-a", "external", "Select an installation"),
    ("lab", "example-a", "missing", "Cannot find the external"),
    ("lab", "absent", "external", "Missing or inaccessible"),
    ("lab", "example-a", "inside", "outside the automation checkout"),
    ("lab", "example-a", "relative", "must point to an absolute"),
])
def test_invalid_discovery(tmp_path, environment, installation, setting, message):
    checkout = tmp_path / "automation"
    checkout.mkdir()
    for path in (tmp_path / "external", checkout / "inside"):
        synthetic_installation(path)
    locations = {"inside": str(checkout / "inside"), "relative": "external"}
    with pytest.raises(validation.InvalidConfiguration, match=message):
        validation.external_installation(environment, installation, locations.get(setting, str(tmp_path / setting)), checkout)


def test_symlink_and_write_permissions(tmp_path):
    inventory = synthetic_installation(tmp_path / "external")
    hosts = inventory / "hosts.yml"
    hosts.chmod(0o666)
    with pytest.raises(validation.InvalidConfiguration, match="Unsafe permissions"):
        take_snapshot(inventory, tmp_path / "first")
    hosts.rename(tmp_path / "copied.yml")
    hosts.symlink_to(tmp_path / "copied.yml")
    with pytest.raises(validation.InvalidConfiguration, match="without symlinks"):
        take_snapshot(inventory, tmp_path / "second")


def test_installation_cannot_overlap_checkout(tmp_path):
    root = tmp_path / "external"
    installation = synthetic_installation(root).parent
    with pytest.raises(validation.InvalidConfiguration, match="selected installation separate"):
        validation.external_installation("lab", "example-a", str(root), installation)


@pytest.mark.parametrize(("content", "message"), [
    ("bad: [\n", "Invalid static YAML"),
    ("sp_ops_schema_version: 1\nsp_ops_schema_version: 1\n", "Invalid static YAML"),
    ("sp_ops_schema_version: &v 1\nexample: *v\n", "Invalid static YAML"),
    ("sp_ops_schema_version: !unsafe 1\n", "Invalid static YAML"),
    ("sp_ops_schema_version: true\n", "Unsupported or missing configuration schema"),
    ("sp_ops_schema_version: 99\n", "Unsupported or missing configuration schema"),
    ("sp_ops_schema_version: 1\nsp_ops_installation: other\n", "Installation identity mismatch"),
    ("unknown_setting: true\n", "Unknown or unsafe variable"),
])
def test_bad_configuration(tmp_path, content, message):
    inventory = synthetic_installation(tmp_path / "external")
    write(inventory / "group_vars/all.yml", content)
    with pytest.raises(validation.InvalidConfiguration, match=message):
        take_snapshot(inventory, tmp_path / "snapshot")


def test_missing_identity(tmp_path):
    inventory = synthetic_installation(tmp_path / "external")
    (inventory / "group_vars/all.yml").unlink()
    with pytest.raises(validation.InvalidConfiguration, match="Missing group_vars/all.yml"):
        take_snapshot(inventory, tmp_path / "snapshot")


@pytest.mark.parametrize("settings", [
    {"ansible_connection": "local"},
    {"ansible_connection": "paramiko"},
    {"ansible_ssh_common_args": "-o HostName=localhost"},
    {"ansible_ssh_host": "localhost"},
    {"ansible_ssh_executable": "ssh-wrapper"},
    {"ansible_host": "{{ lookup('pipe', 'false') }}"},
    {"ansible_port": 0},
    {"ansible_user": "-override"},
])
def test_unsafe_inventory_settings(tmp_path, settings):
    inventory = synthetic_installation(tmp_path / "external", hosts={"node-01": settings})
    with pytest.raises(validation.InvalidConfiguration, match="Unsafe|unsafe|Invalid"):
        take_snapshot(inventory, tmp_path / "snapshot")


def test_conflicting_inline_alias_is_rejected(tmp_path):
    inventory = synthetic_installation(tmp_path / "external")
    data = yaml.safe_load((inventory / "hosts.yml").read_text())
    data["all"]["children"]["conflict"] = {"hosts": {"node-01": {"ansible_host": "192.0.2.22"}}}
    write(inventory / "hosts.yml", yaml.safe_dump(data))
    with pytest.raises(validation.InvalidConfiguration, match="Conflicting inline settings"):
        take_snapshot(inventory, tmp_path / "snapshot")


@pytest.mark.parametrize("target", ["", "all", "ungrouped", "node-*", "node-01,node-02", "node-01:node-02", "missing", "empty"])
def test_target_is_exact(target):
    hostvars = {"node-01": {}, "node-02": {}}
    inventory = {"_meta": {"hostvars": hostvars}, "managed_hosts": {"children": ["service_hosts"], "hosts": ["node-01"]},
                 "service_hosts": {"hosts": ["node-02"]}, "empty": {}}
    assert set(validation.select_hosts(inventory, hostvars, "managed_hosts")) == set(hostvars)
    assert list(validation.select_hosts(inventory, hostvars, "service_hosts")) == ["node-02"]
    with pytest.raises(validation.InvalidConfiguration, match="target|Target"):
        validation.select_hosts(inventory, hostvars, target)


@pytest.mark.parametrize(("policy", "requested", "message"), [
    ({}, "docker", "disabled"),
    ({"admin_access": True}, "admin_access", "unavailable"),
    ({"docker": False}, "docker", "disabled"),
    ({}, "dns_caching", "disabled"),
    ({}, "security_updates", "disabled"),
    ({}, "logging", "disabled"),
    ({}, "missing", "Unknown, blank or duplicate"),
    ({}, "base,base", "Unknown, blank or duplicate"),
    ({}, "base,", "Unknown, blank or duplicate"),
    ({"docker": "true"}, "", "YAML booleans"),
    ({"missing": True}, "", "Invalid sp_ops_capabilities"),
])
def test_capability_gate(policy, requested, message):
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab", "sp_ops_installation": "example-a",
              "sp_ops_capabilities": policy}
    with pytest.raises(validation.InvalidConfiguration, match=message):
        validation.validate_policy(values, "lab", "example-a", requested)


def test_dns_cache_stale_retention_validation():
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a",
              "sp_ops_capabilities": {"dns_caching": True}}
    assert validation.validate_policy(values, "lab", "example-a", "dns_caching")[1] == ["dns_caching"]
    for retention in (-1, 3601, 30.0, True, "30"):
        invalid = {**values, "sp_ops_dns_stale_retention_seconds": retention}
        with pytest.raises(validation.InvalidConfiguration, match="0 through 3600"):
            validation.validate_policy(invalid, "lab", "example-a", "dns_caching")


def test_security_updates_and_logging_are_independent():
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a"}
    for capability in ("security_updates", "logging"):
        policy = {**values, "sp_ops_capabilities": {capability: True}}
        assert validation.validate_policy(policy, "lab", "example-a", capability)[1] == [capability]
        other = "logging" if capability == "security_updates" else "security_updates"
        with pytest.raises(validation.InvalidConfiguration, match="disabled"):
            validation.validate_policy(policy, "lab", "example-a", other)


def test_docker_requires_enabled_firewall():
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a",
              "sp_ops_capabilities": {"docker": True}}
    with pytest.raises(validation.InvalidConfiguration, match="firewall"):
        validation.validate_policy(values, "lab", "example-a", "docker")
    values["sp_ops_capabilities"]["firewall"] = True
    with pytest.raises(validation.InvalidConfiguration, match="all-source SSH ingress"):
        validation.validate_policy(values, "lab", "example-a", "docker")
    values["sp_ops_firewall_allow_ssh_from_anywhere"] = True
    assert validation.validate_policy(values, "lab", "example-a", "docker")[1] == ["docker"]
    values["sp_ops_capabilities"]["docker"] = False
    assert validation.validate_policy(values, "lab", "example-a", "firewall")[1] == ["fail2ban", "firewall"]


@pytest.mark.parametrize("ports,sources,valid", [
    ([], [], True), ([443, 8883], ["192.0.2.0/24", "198.51.100.1/32"], True),
    ([443], [], False), ([], ["192.0.2.0/24"], False),
    ([True], ["192.0.2.0/24"], False), ([65536], ["192.0.2.0/24"], False),
    ([443, 443], ["192.0.2.0/24"], False), ([443], ["0.0.0.0/0"], False),
    ([443], ["192.0.2.1/24"], False), ([443], ["2001:db8::/32"], False),
    ([443], ["192.0.2.0/24 -j ACCEPT"], False),
])
def test_firewall_application_ingress_policy(ports, sources, valid):
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a", "sp_ops_capabilities": {"firewall": True},
              "sp_ops_firewall_allow_ssh_from_anywhere": True,
              "sp_ops_firewall_application_ports": ports, "sp_ops_firewall_application_sources": sources}
    if valid:
        assert validation.validate_policy(values, "lab", "example-a", "firewall")[1] == ["fail2ban", "firewall"]
        rules = validation.firewall_application_rules(values)
        assert len(rules) == len(ports) * len(sources) * 2
        if rules:
            assert rules[0] == ("-A DOCKER-USER -s 192.0.2.0/24 -o docker0 -p tcp -m conntrack "
                                "--ctstate DNAT --ctorigdstport 443 --ctdir ORIGINAL -j RETURN")
    else:
        with pytest.raises(validation.InvalidConfiguration, match="[Aa]pplication ingress"):
            validation.validate_policy(values, "lab", "example-a", "firewall")


@pytest.mark.parametrize("key", ["sp_ops_docker_log_max_size_mb", "sp_ops_docker_log_max_files"])
@pytest.mark.parametrize("limit", [0, -1, True, 20.0, "20", 2**31])
def test_docker_log_limits_require_positive_integers(key, limit):
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a",
              "sp_ops_capabilities": {"docker": True, "firewall": True},
              "sp_ops_firewall_allow_ssh_from_anywhere": True,
              key: limit}
    with pytest.raises(validation.InvalidConfiguration, match="positive integer"):
        validation.validate_policy(values, "lab", "example-a", "docker")


@pytest.mark.parametrize("limit", [0, -1, True, 256.0, "256", 2**43])
def test_journal_limit_requires_positive_integer(limit):
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a",
              "sp_ops_capabilities": {"logging": True},
              "sp_ops_journal_max_use_mb": limit}
    with pytest.raises(validation.InvalidConfiguration, match="positive integer"):
        validation.validate_policy(values, "lab", "example-a", "baseline")


@pytest.mark.parametrize("directive", [
    "Match exec false",
    "Include another.config",
    "ProxyJump proxy.example.invalid",
    "ProxyCommand false",
    "CanonicalizeHostname yes",
    "LocalCommand false",
])
def test_unbounded_ssh_configuration_is_rejected(tmp_path, directive):
    config = tmp_path / "ssh"
    config.mkdir(mode=0o700)
    write(config / "config", f"Host *\n  {directive}\n")
    with pytest.raises(validation.InvalidConfiguration, match="Unsupported SSH config directive"):
        validation.ssh_config(tmp_path, tmp_path)


@pytest.fixture
def controller(monkeypatch):
    local = {ipaddress.ip_address(a) for a in ("192.0.2.10", "2001:db8::10", "127.0.0.1")}
    monkeypatch.setattr(validation, "controller_identity", lambda: ({"controller", "controller.example.invalid", "localhost"}, local))
    return local


@pytest.mark.parametrize("destination", ["localhost", "controller.example.invalid", "controller",
                                          "127.33.0.2", "::1", "192.0.2.10", "2001:db8::10",
                                          "::ffff:192.0.2.10", "0.0.0.0", "::", "224.0.0.1"])
def test_local_destinations_rejected(controller, destination):
    with pytest.raises(validation.InvalidConfiguration, match="Control-node|Local or unsafe"):
        validation.resolve_destinations(["node-01"], {"node-01": validation.SshRoute(
            destination, destination, 22, "any", "operator",
        )})


def resolver_records(*addresses):
    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0))
            if ":" in address else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))
            for address in addresses]


def synthetic_route(name, family="any"):
    return validation.SshRoute(name, name, 22, family, "operator")


def test_mixed_dns_rejected_even_with_ipv4_ssh(controller, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: resolver_records("192.0.2.20", "2001:db8::10"))
    with pytest.raises(validation.InvalidConfiguration, match="all DNS answers"):
        validation.resolve_destinations(["node-01"], {"node-01": synthetic_route("alias.example.invalid", "inet")})


def test_same_lan_and_vpn_are_allowed(controller, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: resolver_records("192.0.2.20", "2001:db8::20"))
    result = validation.resolve_destinations(["node-01"], {"node-01": synthetic_route("alias.example.invalid")})
    assert result[0]["addresses"] == ["192.0.2.20", "2001:db8::20"]


def test_unresolved_host_fails_safely(controller, monkeypatch):
    def unresolvable(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "synthetic")

    monkeypatch.setattr(socket, "getaddrinfo", unresolvable)
    with pytest.raises(validation.InvalidConfiguration, match="Cannot resolve"):
        validation.resolve_destinations(["node-01"], {"node-01": synthetic_route("alias.example.invalid")})


def test_overlapping_dns_results_are_rejected(controller, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: resolver_records("192.0.2.20"))
    effective = {f"node-{index}": synthetic_route(name)
                 for index, name in enumerate(("first.example.invalid", "second.example.invalid"))}
    with pytest.raises(validation.InvalidConfiguration, match="Duplicate SSH destination"):
        validation.resolve_destinations(effective, effective)


def test_effective_ssh_alias_and_port(tmp_path, controller):
    ssh_dir = tmp_path / "ssh"
    ssh_dir.mkdir(mode=0o700)
    write(ssh_dir / "config", "Host dispatch\n  HostName 192.0.2.10\n  Port 2222\n  User operator\n")
    config = validation.ssh_config(tmp_path, tmp_path)
    checked = validation.effective_ssh_settings({"node-01": {"ansible_host": "dispatch", "ansible_port": 2200}}, config)
    assert checked["node-01"] == validation.SshRoute("dispatch", "192.0.2.10", 2200, "any", "operator")
    with pytest.raises(validation.InvalidConfiguration, match="Local or unsafe"):
        validation.resolve_destinations(checked, checked)
    with pytest.raises(validation.InvalidConfiguration, match="Duplicate SSH destination"):
        validation.effective_ssh_settings({"node-01": {"ansible_host": "dispatch"},
                                           "node-02": {"ansible_host": "192.0.2.10", "ansible_port": 2222}}, config)


def test_missing_interface_identity_fails_closed(monkeypatch):
    monkeypatch.setattr(validation, "local_command", lambda *a, **k: json.dumps([]))
    with pytest.raises(validation.InvalidConfiguration, match="interface addresses"):
        validation.controller_identity()


def test_native_and_make_select_independent_inventories(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external, hosts={"node-01": {"ansible_host": "192.0.2.21"}})
    synthetic_installation(external, installation="example-b", hosts={
        "node-01": {"ansible_host": "198.51.100.21"}, "node-02": {"ansible_host": "2001:db8::21"},
    })
    synthetic_installation(external, "other", "example-a", {"node-01": {"ansible_host": "203.0.113.21"}})
    env = playbook_env(tmp_path, external, "managed_hosts")
    result = native(ROOT, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "192.0.2.21" in result.stdout and "198.51.100.21" not in result.stdout
    result = subprocess.run(
        ["make", "validate", "ENV=lab", "INSTALLATION=example-b", "TARGET=managed_hosts"],
        cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "198.51.100.21" in result.stdout and "2001:db8::21" in result.stdout and "192.0.2.21" not in result.stdout
    env["SP_OPS_ENV"] = "other"
    result = native(ROOT, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "203.0.113.21" in result.stdout and "192.0.2.21" not in result.stdout


def test_native_guard_rejects_controller_before_contact(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external, hosts={"node-01": {"ansible_host": "127.0.0.1"}})
    result = native(ROOT, playbook_env(tmp_path, external, "managed_hosts"))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "Local or unsafe SSH destination rejected" in result.stdout
    assert "unreachable=0" in result.stdout


def test_both_entry_points_ignore_ambient_ansible_startup_settings(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external)
    env = playbook_env(tmp_path, external, "node-01")
    write(Path(env["ANSIBLE_CONFIG"]), "[defaults\n")
    env.update(ANSIBLE_INVENTORY_ENABLED="ansible.builtin.yaml",
               ANSIBLE_STDOUT_CALLBACK="fixture_missing_callback")
    result = native(ROOT, env)
    assert result.returncode == 0 and "192.0.2.21" in result.stdout, result.stdout + result.stderr
    result = subprocess.run(
        ["make", "validate", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"],
        cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
    )
    assert result.returncode == 0 and "192.0.2.21" in result.stdout, result.stdout + result.stderr


def test_make_target_input_is_data(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external)
    marker = tmp_path / "expanded"
    result = subprocess.run(
        ["make", "validate", "ENV=lab", "INSTALLATION=example-a", f"TARGET=$(shell touch {marker})"],
        cwd=ROOT, env=playbook_env(tmp_path, external, ""), text=True, capture_output=True, timeout=30,
    )
    assert result.returncode == 2 and "Target is unknown" in result.stdout, result.stdout + result.stderr
    assert not marker.exists()


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=SP-OPS fixture", "-c", "user.email=fixture@example.invalid",
                           "-c", "commit.gpgsign=false", *args],
                          cwd=cwd, check=True, capture_output=True, text=True, timeout=15,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})


def test_checkout_update_preserves_external_settings(tmp_path):
    external = tmp_path / "external"
    inventory = synthetic_installation(external)
    ssh = inventory.parent / "ssh"
    ssh.mkdir(mode=0o700)
    key = ssh / "test-host"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                   check=True, capture_output=True, timeout=15)
    write(ssh / "known_hosts", "192.0.2.21 " + key.with_suffix(".pub").read_text())
    key.unlink()
    key.with_suffix(".pub").unlink()
    original = {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()}
    source = tmp_path / "source"
    source.mkdir()
    for name in (".gitignore", ".env.example"):
        shutil.copyfile(ROOT / name, source / name)
    shutil.copytree(ROOT / "playbooks", source / "playbooks", ignore=shutil.ignore_patterns("__pycache__"))
    action = source / "playbooks/action_plugins/sp_ops_validate.py"
    action.write_text(action.read_text().replace('"base": True,', '"base": False,'))
    git(source, "init", "-q", "--initial-branch=main", "--template=")
    git(source, "add", ".")
    git(source, "commit", "-qm", "Initial validation fixture")
    checkout = tmp_path / "checkout"
    git(tmp_path, "clone", "-q", "--no-local", str(source), str(checkout))
    (checkout / ".venv").symlink_to(Path(sys.executable).parent.parent, target_is_directory=True)
    env = playbook_env(tmp_path, "", "node-01", environment="", installation="")
    env["SP_OPS_VALIDATE_SSH"] = "1"
    config = f'SP_OPS_LOCAL="{external}"\nSP_OPS_DEFAULT_ENV=lab\nSP_OPS_DEFAULT_INSTALLATION=example-a\n'
    write(checkout / ".env", config)
    before = native(checkout, env)
    assert before.returncode == 0, before.stdout + before.stderr

    action.write_text(action.read_text().replace('"base": False,', '"base": True,'))
    git(source, "add", "playbooks/action_plugins/sp_ops_validate.py")
    git(source, "commit", "-qm", "Advertise a synthetic new capability")
    git(checkout, "pull", "--ff-only")
    after = native(checkout, env)
    assert after.returncode == 0 and '"enabled_capabilities": []' in after.stdout, after.stdout + after.stderr
    env["SP_OPS_CAPABILITIES"] = "base"
    disabled = native(checkout, env)
    assert disabled.returncode == 2 and "base is disabled" in disabled.stdout
    env["SP_OPS_CAPABILITIES"] = ""
    assert (checkout / ".env").read_text() == config
    replacement = tmp_path / "replacement"
    git(tmp_path, "clone", "-q", "--no-local", str(source), str(replacement))
    (replacement / ".venv").symlink_to(Path(sys.executable).parent.parent, target_is_directory=True)
    write(replacement / ".env", config)
    recreated = native(replacement, env)
    assert recreated.returncode == 0, recreated.stdout + recreated.stderr
    assert {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()} == original


def test_guarded_snapshot_requires_launcher_provision(tmp_path, monkeypatch):
    monkeypatch.setenv("SP_OPS_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("SP_OPS_OPERATION", "provision")
    assert validation.provision_snapshot() == tmp_path / "provision"
    monkeypatch.setenv("SP_OPS_OPERATION", "validate")
    with pytest.raises(validation.InvalidConfiguration, match="SP-OPS launcher"):
        validation.provision_snapshot()
