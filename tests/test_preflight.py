"""Preflight guards and the native Ansible/OpenSSH transport."""

import errno
import getpass
import os
import pty
import select
import shlex
import shutil
import signal
import socket
import subprocess
import time

import pytest

from test_validation import ROOT, native, playbook_env, synthetic_installation, write
from playbooks.action_plugins import sp_ops_validate as validation
from ansible.plugins.loader import connection_loader, init_plugin_loader

FIXTURE_REPLY = "synthetic-phrase"


def key(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", path],
                   check=True, capture_output=True, timeout=10)
    return path.with_suffix(".pub").read_text()


@pytest.fixture(scope="session")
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
    unprivileged = case in {"passwordless", "password-protected", "wrong-sudo", "missing-sudo", "sudo-route-drift"} or (
        case.startswith("base-") and case != "base-root"
    )
    remote = write(tmp_path / "remote", f"""#!/usr/bin/python3
import os
import shlex
import sys

command = shlex.split(os.environ["SSH_ORIGINAL_COMMAND"])
if command[:2] == ["/bin/sh", "-c"]:
    command = shlex.split(command[2])
case = {case!r}
if case.startswith("base-"):
    from pathlib import Path
    with Path(__file__).with_name("contacts").open("a") as log:
        log.write("contact\\n")
if command[0] == "/usr/bin/timeout":
    print("hostname=fixture-host.example.test\\nos=ubuntu\\nversion=26.04.1 LTS\\narchitecture=x86_64")
    print("python=" if case == "base-no-python" else "python=3.14.4")
    print("administration=" + {"'unavailable'" if unprivileged else "'root'"})
    print("complete=yes")
    sys.exit(0)
if case.startswith("base-transfer") and command[0] != "/usr/bin/sudo":
    # The disposable service shares the controller's fixture filesystem.
    # Run Ansible's staging and cleanup shell commands under the test account.
    if command[0] == "dd":
        destination = Path(next(arg[3:] for arg in command if arg.startswith("of=")))
        assert destination.is_relative_to(Path(__file__).parent)
        Path(__file__).with_name("transferred").touch()
        if case == "base-transfer-interrupt":
            destination.write_bytes(sys.stdin.buffer.read(2))
            sys.exit(1)
        if case == "base-transfer-drift":
            Path(__file__).with_name("simulated").touch()
    os.execv("/bin/sh", ["/bin/sh", "-c", os.environ["SSH_ORIGINAL_COMMAND"]])
if case == "base-root":
    assert "/usr/bin/python3" in command
    os.execv("/bin/sh", ["/bin/sh", "-c", os.environ["SSH_ORIGINAL_COMMAND"]])
assert command[0] == "/usr/bin/sudo" and "-k" in command
assert command[command.index("-u") + 1] == "root"
shell = command[command.index("-u") + 2:][:3]
assert shell[0:2] == ["/bin/sh", "-c"]
if case.startswith("base-") and case not in {"base-interactive", "base-transfer-interactive", "base-vault", "base-vault-wrong"}:
    assert "-n" in command
assert {FIXTURE_REPLY!r} not in os.environ["SSH_ORIGINAL_COMMAND"]
if case not in ("passwordless", "base-apply", "base-plan-reject", "base-route-drift", "base-no-python",
                "base-transfer", "base-transfer-interrupt", "base-transfer-drift"):
    if "-n" in command:
        sys.exit("sudo: a password is required")
    sys.stderr.write(command[command.index("-p") + 1])
    sys.stderr.flush()
    answer = sys.stdin.buffer.readline().rstrip(b"\\n")
    if answer != {FIXTURE_REPLY.encode()!r}:
        sys.exit("Sorry, try again.")
if shell[-1].endswith(" ; /usr/bin/id -u"):
    print(shell[-1].split()[1] + "\\n0")
else:
    # Execute only a pipelined Ansible module on the disposable service.
    # The copied role uses synthetic dpkg-query and apt-get executables.
    assert case.startswith("base-") and shell[-1].endswith("/usr/bin/python3")
    os.execv(shell[0], shell)
""")
    config = write(tmp_path / "sshd_config", f"""ListenAddress 127.0.0.1
Port {port}
HostKey {host_key}
AuthorizedKeysFile {authorized}
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PidFile {tmp_path / 'sshd.pid'}
ForceCommand /usr/bin/python3 {shlex.quote(str(remote))}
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


@pytest.mark.parametrize("case", ["passwordless", "password-protected", "wrong-sudo", "missing-sudo", "sudo-route-drift"])
def test_guarded_sudo_transport(ssh_service, monkeypatch, case):
    route, public, snapshot = ssh_service
    name = validation.host_key_name(route)
    write(snapshot / "known_hosts", f"{name} {public}")
    write(snapshot / "baseline", validation.SSH_BASELINE.read_text() + "\nIdentityFile none\n")
    pins = validation.inspect_pins(snapshot / "known_hosts", name, "node-01")
    destination = {"host": "node-01", "addresses": ["127.0.0.1"]}
    resolutions = []

    def resolve(*_):
        resolutions.append(destination)
        return [] if case == "sudo-route-drift" and len(resolutions) == 2 else [destination]

    monkeypatch.setattr(validation, "resolve_destinations", resolve)
    password = {"password-protected": FIXTURE_REPLY, "wrong-sudo": "incorrect-phrase"}.get(case, "")
    if case == "sudo-route-drift":
        with pytest.raises(validation.InvalidConfiguration, match="destination changed"):
            validation.run_preflight(connection_loader, snapshot, "node-01", route, destination, pins)
    else:
        result = validation.run_preflight(connection_loader, snapshot, "node-01", route, destination, pins,
                                          become_password=password)
        assert FIXTURE_REPLY not in repr(result) and "incorrect-phrase" not in repr(result)
        if case in {"missing-sudo", "wrong-sudo"}:
            assert result["prerequisite_errors"] and result["host"]["administration"] == "unavailable"
        else:
            assert not result["prerequisite_errors"] and result["host"]["administration"] == "root"
            assert result["ssh"]["sudo_transport"]["peer_fingerprint"] in pins
    assert len(resolutions) == 2


def test_minimal_python_findings():
    facts, errors, warnings = validation.probe_findings(
        "hostname=fixture-host.example.test\nos=ubuntu\nversion=26.04.1 LTS\narchitecture=x86_64\n"
        "python=\nadministration=unavailable\nfirewalld-active=active\ncomplete=yes\n")
    assert facts["hostname"] == "fixture-host.example.test"
    assert facts["python"] == "unavailable"
    assert len(errors) == 1 and "Python" in errors[0]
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

def test_interactive_preflight_requires_a_terminal(tmp_path):
    external = tmp_path / "external"
    synthetic_installation(external)
    result = subprocess.run(
        ["make", "preflight-interactive", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"],
        cwd=ROOT, env=playbook_env(tmp_path, external, "node-01"),
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 2 and "from a terminal" in result.stderr


@pytest.mark.parametrize("case", ["password-protected"])
def test_make_interactive_uses_ansible_terminal_prompt(ssh_service, tmp_path):
    route, public, _ = ssh_service
    install = synthetic_installation(tmp_path / "external", hosts={
        "node-01": {"ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user},
    }).parent
    (install / "ssh").mkdir(mode=0o700)
    write(install / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    checkout = tmp_path / "checkout"
    shutil.copytree(ROOT / "playbooks", checkout / "playbooks", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(ROOT / "Makefile", checkout / "Makefile")
    (checkout / ".venv").symlink_to(ROOT / ".venv", target_is_directory=True)
    with (checkout / "playbooks/action_plugins/sp_ops_validate.py").open("a") as fixture:
        # Permit only the disposable loopback fixture in this temporary
        # checkout. The real controller guard is tested on the normal entry point.
        fixture.write(f"""

def resolve_destinations(hosts, effective):
    assert list(hosts) == ["node-01"]
    assert effective["node-01"].destination == "127.0.0.1"
    assert effective["node-01"].port == {route.port}
    return [{{"host": "node-01", "destination": "127.0.0.1", "port": {route.port}, "addresses": ["127.0.0.1"]}}]
""")
    env = playbook_env(tmp_path, tmp_path / "external", "node-01")
    args = ["make", "preflight-interactive", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01"]
    status, output = run_with_become_prompt(checkout, args, env)
    assert status == 0, output
    assert '"sudo_transport"' in output


def run_with_become_prompt(checkout, args, env):
    pid, terminal = pty.fork()
    if pid == 0:
        os.chdir(checkout)
        os.execvpe(args[0], args, env)

    output = bytearray()
    replied = False
    deadline = time.monotonic() + 30
    try:
        while time.monotonic() < deadline and select.select([terminal], [], [], deadline - time.monotonic())[0]:
            try:
                chunk = os.read(terminal, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            output.extend(chunk)
            if not replied and b"BECOME password:" in output:
                os.write(terminal, FIXTURE_REPLY.encode() + b"\n")
                replied = True
        else:
            os.killpg(pid, signal.SIGKILL)
            pytest.fail("Interactive preflight did not finish in time")
    finally:
        os.close(terminal)
        _, status = os.waitpid(pid, 0)
    assert replied, "Ansible did not prompt for become"
    assert FIXTURE_REPLY.encode() not in output, "The synthetic sudo password was echoed"
    return os.waitstatus_to_exitcode(status), output.decode(errors="replace")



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
