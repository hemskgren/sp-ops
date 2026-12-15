"""Preflight guards and the native Ansible/OpenSSH transport."""

import getpass
import shutil
import socket
import subprocess
import time

import pytest

from test_validation import ROOT, native, playbook_env, synthetic_installation, write
from playbooks.action_plugins import sp_ops_validate as validation
from ansible.plugins.loader import connection_loader, init_plugin_loader


def key(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", path],
                   check=True, capture_output=True, timeout=10)
    return path.with_suffix(".pub").read_text()


@pytest.fixture(scope="module")
def ansible_plugins():
    init_plugin_loader()


@pytest.fixture
def ssh_service(tmp_path, monkeypatch, ansible_plugins, case):
    sshd = shutil.which("sshd", path="/usr/sbin:/usr/bin")
    if sshd is None:
        pytest.skip("Disposable transport test requires OpenSSH server")
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    user = getpass.getuser()
    host_key = tmp_path / "host"
    public = key(host_key)
    identity = tmp_path / "operator"
    authorized = write(tmp_path / "authorized", key(identity))
    config = write(tmp_path / "sshd_config", f"""ListenAddress 127.0.0.1
Port {port}
HostKey {host_key}
AuthorizedKeysFile {authorized}
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PidFile {tmp_path / 'sshd.pid'}
ForceCommand printf 'os=ubuntu\\nversion=26.04.1 LTS\\narchitecture=x86_64\\npython=3.14.4\\nadministration=root\\ncomplete=yes\\n'
""")
    if case == "incompatible":
        with config.open("a") as server_config:
            server_config.write("KexAlgorithms curve25519-sha256\n")
    daemon = subprocess.Popen([sshd, "-D", "-e", "-f", config], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    agent = None
    try:
        for _ in range(50):
            if daemon.poll() is not None:
                pytest.skip("The disposable sshd could not start in this environment")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("Disposable sshd did not listen")
        sock = tmp_path / "agent"
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(0.05)
        monkeypatch.setenv("SSH_AUTH_SOCK", str(sock))
        subprocess.run(["ssh-add", identity], check=True, capture_output=True, timeout=5)
        route = validation.SshRoute("node-01", "fixture.example.invalid", port, "inet", user)
        yield route, public, tmp_path
    finally:
        if agent is not None:
            agent.terminate()
            agent.wait(timeout=5)
        daemon.terminate()
        daemon.communicate(timeout=5)


@pytest.mark.parametrize("case", ["success", "changed", "unknown", "credentials", "incompatible", "destination-changed"])
def test_disposable_transport(ssh_service, monkeypatch, case):
    route, public, snapshot = ssh_service

    name = validation.host_key_name(route)
    if case == "changed":
        public = key(snapshot / "wrong")
    write(snapshot / "known_hosts", "" if case == "unknown" else f"{name} {public}")
    write(snapshot / "baseline", validation.SSH_BASELINE.read_text() + "\nIdentityFile none\n")
    pins = [] if case == "unknown" else validation.inspect_pins(snapshot / "known_hosts", name, "node-01")
    if case == "credentials":
        subprocess.run(["ssh-add", "-D"], check=True, capture_output=True, timeout=5)
    destination = {"host": "node-01", "addresses": ["127.0.0.1"]}
    # Only the re-resolution is simulated here. Production controller and
    # loopback exclusion is tested separately through both entry points.
    monkeypatch.setattr(validation, "resolve_destinations",
                        lambda *_: [] if case == "destination-changed" else [destination])
    if case == "success":
        result = validation.run_preflight(connection_loader, snapshot, "node-01", route, destination, pins)
        assert not result["prerequisite_errors"]
        assert result["ssh"]["peer_fingerprint"] in pins
        assert result["ssh"]["key_exchange"] in {
            "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
        }
        assert result["ssh"]["authentication"] == "publickey"
    else:
        errors = {"changed": "host key verification", "unknown": "host key verification",
                  "credentials": "administrator authentication", "incompatible": "negotiate baseline",
                  "destination-changed": "destination changed"}
        with pytest.raises(validation.InvalidConfiguration, match=errors[case]):
            validation.run_preflight(connection_loader, snapshot, "node-01", route, destination, pins)


def test_minimal_python_and_privilege_findings():
    facts, errors, warnings = validation.probe_findings(
        "os=ubuntu\nversion=26.04.1 LTS\narchitecture=x86_64\n"
        "python=\nadministration=unavailable\nfirewalld-active=active\ncomplete=yes\n")
    assert facts["python"] == "unavailable"
    assert len(errors) == 2 and "Python" in errors[0] and "sudo" in errors[1]
    assert any("firewalld" in warning for warning in warnings)


def test_preflight_guards_before_connection(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external, hosts={"node-01": {"ansible_host": "127.0.0.1"}})
    env = playbook_env(tmp_path, external, "node-01")
    env["SP_OPS_PREFLIGHT"] = "1"
    result = native(ROOT, env)
    assert result.returncode == 2 and "unsafe SSH destination rejected" in result.stdout
    result = subprocess.run(["make", "preflight", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 2 and "unsafe SSH destination rejected" in result.stdout


@pytest.mark.parametrize(("target", "message"), [
    ("managed_hosts", "exact alias of one inventory host"),
    ("node-01", "Missing installation ssh/known_hosts"),
])
def test_preflight_requires_one_explicit_host_and_local_pins(tmp_path, target, message):
    external = tmp_path / "external"
    synthetic_installation(external)
    env = playbook_env(tmp_path, external, target)
    env["SP_OPS_PREFLIGHT"] = "1"
    result = native(ROOT, env)
    assert result.returncode == 2 and message in result.stdout
