"""Offline checks with native OpenSSH and disposable public key pins."""

import socket
import subprocess

import pytest

from playbooks.action_plugins import sp_ops_validate as validation
from test_validation import ROOT, native, playbook_env, synthetic_installation, write


@pytest.fixture
def public_key(tmp_path):
    key = tmp_path / "synthetic-host-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "synthetic", "-f", key],
        check=True, capture_output=True, timeout=15,
    )
    return key.with_suffix(".pub").read_text().strip()


@pytest.mark.parametrize("hashed", [False, True])
def test_native_pins_match_exact_name_and_port(tmp_path, public_key, hashed):
    pins = write(tmp_path / "known_hosts", f"[node.example.invalid]:2222 {public_key}\n")
    if hashed:
        subprocess.run(["ssh-keygen", "-H", "-f", pins], check=True, capture_output=True, timeout=15)
    fingerprints = validation.inspect_pins(pins, "[node.example.invalid]:2222", "node-01")
    expected = subprocess.check_output(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", tmp_path / "synthetic-host-key.pub"], text=True, timeout=15,
    ).split()[1]
    assert fingerprints == [expected]
    with pytest.raises(validation.InvalidConfiguration, match="No usable pin"):
        validation.inspect_pins(pins, "node.example.invalid", "node-01")


@pytest.mark.parametrize("pin", ["*.example.invalid", "@cert-authority node.example.invalid",
                                  "@revoked node.example.invalid", "node.example.invalid,other.example.invalid"])
def test_baseline_requires_individual_host_pins(tmp_path, public_key, pin):
    pins = write(tmp_path / "known_hosts", f"{pin} {public_key}\n")
    with pytest.raises(validation.InvalidConfiguration, match="Unsupported pin|No usable pin"):
        validation.inspect_pins(pins, "node.example.invalid", "node-01")


def test_rsa_key_is_not_a_v1_pin(tmp_path):
    key = tmp_path / "synthetic-rsa"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "synthetic", "-f", key],
        check=True, capture_output=True, timeout=30,
    )
    pin = key.with_suffix(".pub").read_text()
    pins = write(tmp_path / "known_hosts", f"node.example.invalid {pin}")
    with pytest.raises(validation.InvalidConfiguration, match="Unsupported pin"):
        validation.inspect_pins(pins, "node.example.invalid", "node-01")


def test_openssh_applies_exact_v1_profile(tmp_path):
    route = validation.SshRoute("node-01", "node.example.invalid", 2222, "inet6", "operator")
    pins = tmp_path / "known_hosts"
    output = subprocess.check_output(
        ["ssh", "-G", *validation.client_arguments(route, "2001:db8::21", pins)],
        text=True, stderr=subprocess.PIPE, timeout=15,
    )
    settings = dict(line.split(" ", 1) for line in output.splitlines() if " " in line)
    assert settings["hostkeyalias"] == "[node.example.invalid]:2222"
    assert settings["hostname"] == "2001:db8::21"
    assert settings["port"] == "2222" and settings["user"] == "operator"
    assert settings["addressfamily"] == "inet6"
    assert settings["stricthostkeychecking"] in {"yes", "true"}
    assert settings["userknownhostsfile"] == str(pins)
    assert settings["globalknownhostsfile"] == "none"
    assert settings["verifyhostkeydns"] in {"no", "false"}
    assert settings["updatehostkeys"] in {"no", "false"}
    assert settings["controlmaster"] in {"no", "false"}
    assert settings.get("controlpath", "none") == "none"
    assert settings["preferredauthentications"] == "publickey"
    assert settings["hostkeyalgorithms"] == settings["pubkeyacceptedalgorithms"] == "ssh-ed25519"
    assert settings["requiredrsasize"] == "3072"
    assert settings["fingerprinthash"].lower() == "sha256"
    assert settings["kexalgorithms"].split(",") == [
        "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    ]
    assert settings["ciphers"].split(",") == ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
    assert settings["macs"].split(",") == ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"]
    assert settings["warnweakcrypto"] == "yes"


def test_unsupported_policy_fails_with_client_diagnostic(tmp_path, public_key, monkeypatch):
    ssh = tmp_path / "ssh"
    ssh.mkdir(mode=0o700)
    write(ssh / "known_hosts", f"192.0.2.21 {public_key}\n")
    unsupported = write(tmp_path / "unsupported.conf", "KexAlgorithms fixture-unsupported\n")
    monkeypatch.setattr(validation, "SSH_BASELINE", unsupported)
    route = validation.SshRoute("node-01", "192.0.2.21", 22, "inet", "operator")
    with pytest.raises(validation.InvalidConfiguration, match="OpenSSH cannot apply SSH baseline v1"):
        validation.validate_ssh_trust(
            tmp_path, tmp_path, [{"host": "node-01", "addresses": ["192.0.2.21"]}], {"node-01": route},
        )


def test_vetted_ipv6_scope_is_retained(monkeypatch):
    monkeypatch.setattr(validation, "controller_identity", lambda: (set(), set()))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::21", 0, 0, 7)),
    ])
    route = validation.SshRoute("node-01", "fe80::21%7", 22, "inet6", "operator")
    destination, = validation.resolve_destinations(["node-01"], {"node-01": route})
    assert destination["addresses"] == ["fe80::21%7"]


def test_make_and_native_ssh_check_share_installation_scope(tmp_path, public_key):
    external = tmp_path / "external"
    settings = {"node-01": {"ansible_host": "dispatch", "ansible_user": "operator"}}
    installed = {}
    for name in ("example-a", "example-b"):
        inventory = synthetic_installation(external, installation=name, hosts=settings)
        ssh = inventory.parent / "ssh"
        ssh.mkdir(mode=0o700)
        write(ssh / "config", "Host dispatch\n  HostName 192.0.2.21\n  Port 2222\n")
        installed[name] = ssh
    pins = write(installed["example-a"] / "known_hosts", f"[192.0.2.21]:2222 {public_key}\n")
    before = pins.read_bytes()
    write(installed["example-b"] / "known_hosts", f"192.0.2.21 {public_key}\n")
    env = playbook_env(tmp_path, external, "node-01")
    result = subprocess.run(
        ["make", "validate-ssh", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"],
        cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[192.0.2.21]:2222" in result.stdout and "SHA256:" in result.stdout
    env["SP_OPS_VALIDATE_SSH"] = "1"
    result = native(ROOT, env)
    assert result.returncode == 0 and "[192.0.2.21]:2222" in result.stdout, result.stdout + result.stderr
    env["SP_OPS_INSTALLATION"] = "example-b"
    result = native(ROOT, env)
    assert result.returncode == 2 and "No usable pin" in result.stdout
    assert pins.read_bytes() == before


def test_controller_exclusion_precedes_trust_check(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external, hosts={"node-01": {"ansible_host": "127.0.0.1"}})
    env = playbook_env(tmp_path, external, "node-01")
    env["SP_OPS_VALIDATE_SSH"] = "1"
    result = native(ROOT, env)
    assert result.returncode == 2 and "Local or unsafe SSH destination rejected" in result.stdout
    assert "Missing installation ssh/known_hosts" not in result.stdout


@pytest.mark.parametrize("kind", ["missing", "symlink", "group-writable"])
def test_known_hosts_path_checks(tmp_path, public_key, kind):
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    expected = "Missing installation ssh/known_hosts"
    if kind != "missing":
        ssh = tmp_path / "ssh"
        ssh.mkdir(mode=0o700)
        if kind == "symlink":
            alternate = write(tmp_path / "alternate", f"node.example.invalid {public_key}\n")
            (ssh / "known_hosts").symlink_to(alternate)
            expected = "without symlinks"
        else:
            write(ssh / "known_hosts", f"node.example.invalid {public_key}\n").chmod(0o660)
            expected = "Unsafe permissions"
    with pytest.raises(validation.InvalidConfiguration, match=expected):
        validation.validate_ssh_trust(tmp_path, snapshot, [], {})
