"""Synthetic DNS fixture protocol, isolation and cleanup tests."""

import importlib.util
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

import pytest
import yaml
from ansible.template import Templar, trust_as_template

from test_preflight import ansible_plugins  # noqa: F401

from test_validation import ROOT
from playbooks.action_plugins import sp_ops_validate as validation

FIXTURE_PATH = ROOT / "tests/fixtures/dns_qualification_fixture.py"
SPEC = importlib.util.spec_from_file_location("dns_qualification_fixture", FIXTURE_PATH)
fixture = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = fixture
SPEC.loader.exec_module(fixture)


def dns_query(name, qtype=1):
    labels = b"".join(
        bytes((len(label),)) + label.encode("ascii") for label in name.split(".")
    )
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + (
        labels + b"\0" + struct.pack("!HH", qtype, 1)
    )


def response_flags(packet):
    return struct.unpack("!H", packet[2:4])[0]


def test_fixture_returns_positive_ttl_and_negative_soa_ttl():
    name = "positive.run.invalid"
    query = dns_query(name)
    decoded, question, (qtype, _) = fixture.decode_question(query)
    answer = fixture.response(query, question, qtype, "answer")
    answer_offset = 12 + len(question)
    assert decoded == name
    assert struct.unpack("!I", answer[answer_offset + 6:answer_offset + 10])[0] == 5

    negative_query = dns_query("missing.run.invalid")
    _, negative_question, (negative_qtype, _) = fixture.decode_question(negative_query)
    negative = fixture.response(negative_query, negative_question, negative_qtype, "answer")
    assert response_flags(negative) & 0xF == 3
    soa_offset = 12 + len(negative_question)
    assert struct.unpack("!I", negative[soa_offset + 6:soa_offset + 10])[0] == 5


def test_fixture_socket_counts_queries_and_supports_fail_and_drop(tmp_path, monkeypatch):
    port_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    port_probe.bind(("127.0.0.1", 0))
    port = port_probe.getsockname()[1]
    port_probe.close()
    monkeypatch.setenv("SP_OPS_DNS_FIXTURE_DIR", str(tmp_path))
    process = subprocess.Popen(
        [
            sys.executable, "-I", str(FIXTURE_PATH), "serve", "127.0.0.1",
            "run.invalid", "--port", str(port),
        ],
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    query = dns_query("positive.run.invalid")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            for attempt in range(10):
                client.sendto(query, ("127.0.0.1", port))
                try:
                    reply, _ = client.recvfrom(1024)
                    break
                except TimeoutError:
                    if process.poll() is not None:
                        pytest.fail(process.stderr.read())
                    time.sleep(0.1)
            else:
                pytest.fail("fixture did not answer within the bounded startup window")
            assert response_flags(reply) & 0xF == 0

            for _ in range(2):
                client.sendto(query, ("127.0.0.1", port))
                client.recvfrom(1024)
            counters = json.loads((tmp_path / "counters.json").read_text())
            assert counters["positive.run.invalid/1"]["queries"] == 3

            (tmp_path / "mode").write_text("servfail")
            client.sendto(query, ("127.0.0.1", port))
            failure, _ = client.recvfrom(1024)
            assert response_flags(failure) & 0xF == 2
            counters = json.loads((tmp_path / "counters.json").read_text())
            assert counters["positive.run.invalid/1"]["last_rcode"] == 2

            (tmp_path / "mode").write_text("drop")
            client.sendto(query, ("127.0.0.1", port))
            with pytest.raises(TimeoutError):
                client.recvfrom(1024)
            counters = json.loads((tmp_path / "counters.json").read_text())
            assert counters["positive.run.invalid/1"]["queries"] == 5
            assert counters["positive.run.invalid/1"]["last_rcode"] is None
    finally:
        process.terminate()
        process.wait(timeout=3)


def test_client_includes_fixture_counter_with_bounded_getent(tmp_path, monkeypatch):
    counters = tmp_path / "counters.json"
    counters.write_text(json.dumps({
        "positive.run.invalid/1": {"queries": 1, "last_rcode": 0}
    }))
    monkeypatch.setattr(fixture, "COUNTERS", counters)
    observed = {}

    def fake_run(argv, **kwargs):
        observed["argv"] = argv
        observed.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, "192.0.2.44 STREAM\n", "")

    monkeypatch.setattr(fixture.subprocess, "run", fake_run)
    result = fixture.run_client("positive.run.invalid.", timeout=15)
    assert result["returncode"] == 0
    assert result["fixture_counter"]["queries"] == 1
    assert observed["argv"] == [
        "/usr/bin/getent", "ahostsv4", "positive.run.invalid."
    ]
    assert observed["timeout"] == 15


def test_qualification_sequence_measures_ttl_stale_and_recovery(monkeypatch):
    clock = 0
    mode = {"value": "answer"}
    calls = {}
    sleeps = []

    def fake_sleep(seconds):
        nonlocal clock
        sleeps.append(seconds)
        clock += seconds

    def fake_client(name, timeout):
        calls[name] = calls.get(name, 0) + 1
        count = calls[name]
        row = {
            "queries": count,
            "last_mode": mode["value"],
            "last_rcode": 0,
            "last_answer_monotonic_ns": 0,
        }
        code = 0
        output = "192.0.2.44 STREAM\n"
        if name.startswith("missing."):
            code, output, row["last_rcode"] = 2, "", 3
            row["queries"] = 1 if count < 3 else 2
        elif name.startswith("positive."):
            row["queries"] = 1 if count < 3 else 2
        elif name.startswith("stale."):
            row["queries"] = count
            row["last_rcode"] = 2 if count > 1 else 0
            row["last_answer_monotonic_ns"] = 12_000_000_000
            code = 0 if count < 4 else 2
        elif name.startswith("recovery."):
            row["queries"] = count
            if count == 2:
                row["last_mode"] = "drop"
                row["last_rcode"] = None
                code, output = 124, ""
            else:
                output = "192.0.2.45 STREAM\n"
        elif name.startswith("recovered."):
            row["queries"] = 1
        else:
            pytest.fail(f"unexpected qualification query: {name}")
        return {
            "returncode": code,
            "duration_seconds": 45 if timeout == 45 else 0.01,
            "start_monotonic_ns": clock * 1_000_000_000,
            "stdout": output,
            "fixture_counter": row,
        }

    monkeypatch.setattr(fixture.time, "sleep", fake_sleep)
    monkeypatch.setattr(fixture, "run_client", fake_client)
    monkeypatch.setattr(
        fixture, "set_mode", lambda value: mode.update(value=value)
    )
    report = fixture.qualify("dnsq.invalid")

    assert report["positive"]["cache_hit"]["fixture_counter"]["queries"] == 1
    assert report["negative"]["after_ttl"]["fixture_counter"]["queries"] == 2
    assert report["stale"]["first_stale_elapsed_seconds"] == 1
    assert report["stale"]["near_limit_elapsed_seconds"] == 21
    assert report["stale"]["after_retention_elapsed_seconds"] == 33
    assert report["upstream_timeout"]["duration_seconds"] == 45
    assert report["recovery"]["fixture_counter"]["last_mode"] == "answer"
    assert mode["value"] == "answer"
    assert sleeps == [6, 6, 6, 20, 12, 6]


def test_fixture_rejects_existing_address_and_route_overlap(monkeypatch):
    address_result = subprocess.CompletedProcess(
        [], 0, '[{"addr_info":[{"local":"198.18.1.1","prefixlen":30}]}]', ""
    )
    route_result = subprocess.CompletedProcess([], 0, "[]", "")
    monkeypatch.setattr(fixture, "run", lambda argv: address_result if "address" in argv else route_result)
    with pytest.raises(RuntimeError, match="overlaps an interface"):
        fixture.check_network("0101abcd")

    address_result = subprocess.CompletedProcess([], 0, "[]", "")
    route_result = subprocess.CompletedProcess(
        [], 0, '[{"dst":"198.18.1.0/30"}]', ""
    )
    monkeypatch.setattr(fixture, "run", lambda argv: address_result if "address" in argv else route_result)
    with pytest.raises(RuntimeError, match="overlaps an existing route"):
        fixture.check_network("0101abcd")


def test_fixture_network_check_fails_closed_on_ip_command_error(monkeypatch):
    monkeypatch.setattr(
        fixture,
        "run",
        lambda argv: subprocess.CompletedProcess(argv, 1, "", "ip failed"),
    )
    with pytest.raises(RuntimeError, match="Could not verify"):
        fixture.check_network("0101abcd")


def test_fixture_commands_have_a_bounded_timeout(monkeypatch):
    observed = {}

    def timeout(argv, **kwargs):
        observed.update(kwargs)
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(fixture.subprocess, "run", timeout)
    result = fixture.run(["/usr/bin/ip", "link", "show"])
    assert result.returncode == 124
    assert observed["timeout"] == 15


@pytest.mark.parametrize(("default_route", "fails"), [
    ("DefaultRoute setting: no", False),
    ("Default Route: no", False),
    ("DefaultRoute setting: yes", True),
    ("Default Route: yes", True),
    ("Default Route: nope", True),
    ("", True),
])
def test_test_link_accepts_both_default_route_formats(ansible_plugins, default_route, fails):
    tasks = yaml.safe_load(
        (ROOT / "playbooks/roles/sp_ops_dns_qualification/tasks/main.yml").read_text()
    )
    task = next(item for block in tasks for item in block.get("block", [])
                if item["name"] == "Verify the test link DNS and route-only domain")
    output = "DNS Servers: 192.0.2.53\n DNS Domain: ~test.invalid\n " + default_route
    variables = {
        "sp_ops_dns_qualification_net": {"namespace_address": "192.0.2.53"},
        "sp_ops_dns_qualification_domain": "test.invalid",
        "sp_ops_dns_qualification_link_status": {
            "stdout": output, "stdout_lines": output.splitlines(),
        },
    }
    assert Templar(variables=variables).evaluate_conditional(
        trust_as_template(task["failed_when"])
    ) is fails


def network_snapshot(lifetime=100, *, address="192.0.2.21", gateway="192.0.2.1",
                     dns="192.0.2.53"):
    return {
        "addresses": json.dumps([{"ifname": "eth0", "addr_info": [{
            "local": address, "preferred_life_time": lifetime, "valid_life_time": lifetime,
        }]}]),
        "routes": json.dumps([{"dst": "default", "gateway": gateway, "expires": lifetime}]),
        "resolved": dns,
    }


@pytest.mark.parametrize("change", ["address", "gateway", "dns", "permanent"])
def test_static_network_comparison_preserves_actual_drift(change):
    before = network_snapshot()
    after = network_snapshot(99, **{
        "address": {"address": "192.0.2.22"},
        "gateway": {"gateway": "192.0.2.2"},
        "dns": {"dns": "192.0.2.54"},
        "permanent": {},
    }[change])
    if change == "permanent":
        after = network_snapshot(4294967295)
    assert fixture.static_network_state(before) == fixture.static_network_state(network_snapshot(99))
    assert fixture.static_network_state(before) != fixture.static_network_state(after)


def test_cleanup_targets_only_temporary_resolver_and_network_state(tmp_path, monkeypatch):
    work = tmp_path / "qualification"
    work.mkdir()
    config_dir = tmp_path / "resolved.conf.d"
    config_dir.mkdir()
    config_file = config_dir / "qualification.conf"
    config_file.write_text(
        "[Resolve]\nCache=yes\nStaleRetentionSec=30\n"
    )
    (work / "resolved-conf-dir-created").touch()
    (work / "resolved-overlay-applied").write_text("applied")
    (work / "snapshot.json").write_text(json.dumps(network_snapshot()))
    monkeypatch.setattr(fixture, "ROOT", work)
    monkeypatch.setattr(fixture, "COUNTERS", work / "counters.json")
    monkeypatch.setattr(fixture, "MODE", work / "mode")
    monkeypatch.setattr(fixture, "SNAPSHOT", work / "snapshot.json")
    monkeypatch.setattr(fixture, "OVERLAY_MARKER", work / "resolved-overlay-applied")
    monkeypatch.setattr(fixture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(fixture, "CONFIG_FILE", config_file)
    monkeypatch.setattr(fixture, "LINK", "spopsq0")
    monkeypatch.setattr(fixture, "NAMESPACE", "spopsdnsq")

    state = {"link": True, "namespace": True, "fixture": True, "watchdog": True}
    commands = []

    def fake_run(argv):
        commands.append(argv)
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            unit_state = (
                "fixture" if argv[3] == fixture.FIXTURE_UNIT else "watchdog"
            )
            return subprocess.CompletedProcess(argv, 0 if state[unit_state] else 3, "", "")
        if argv[:5] == ["/usr/sbin/ip", "-j", "link", "show", "dev"]:
            return subprocess.CompletedProcess(argv, 0 if state["link"] else 1, "[]", "")
        if argv == ["/usr/sbin/ip", "netns", "list"]:
            names = fixture.NAMESPACE + "\n" if state["namespace"] else ""
            return subprocess.CompletedProcess(argv, 0, names, "")
        if argv == ["/usr/bin/systemctl", "stop", fixture.FIXTURE_UNIT]:
            state["fixture"] = False
        elif argv == ["/usr/bin/systemctl", "stop", fixture.WATCHDOG_TIMER]:
            state["watchdog"] = False
        elif argv == ["/usr/sbin/ip", "link", "delete", fixture.LINK]:
            state["link"] = False
        elif argv == ["/usr/sbin/ip", "netns", "delete", fixture.NAMESPACE]:
            state["namespace"] = False
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(fixture, "run", fake_run)
    monkeypatch.setattr(fixture, "snapshot", lambda: network_snapshot(99))
    assert fixture.cleanup(keep=True) == 0
    assert state == {
        "link": False, "namespace": False, "fixture": False, "watchdog": False
    }
    assert not config_file.exists()
    assert not fixture.OVERLAY_MARKER.exists()
    assert all(
        argv[-1] in {"spopsq0", fixture.NAMESPACE, fixture.FIXTURE_UNIT,
                     fixture.WATCHDOG_TIMER,
                     "systemd-resolved.service"}
        or argv == ["/usr/sbin/ip", "netns", "list"]
        or argv[:3] in (
            ["/usr/bin/systemctl", "is-active", "--quiet"],
            ["/usr/sbin/ip", "-j", "link"],
        )
        for argv in commands
    )
    assert fixture.cleanup() == 0
    assert not work.exists()
    assert not config_dir.exists()


def test_cleanup_reports_and_preserves_state_on_unexpected_drift(tmp_path, monkeypatch):
    work = tmp_path / "qualification"
    work.mkdir()
    snapshot_file = work / "snapshot.json"
    snapshot_file.write_text(json.dumps({"state": "before"}))
    monkeypatch.setattr(fixture, "ROOT", work)
    monkeypatch.setattr(fixture, "COUNTERS", work / "counters.json")
    monkeypatch.setattr(fixture, "MODE", work / "mode")
    monkeypatch.setattr(fixture, "SNAPSHOT", snapshot_file)
    monkeypatch.setattr(fixture, "OVERLAY_MARKER", work / "resolved-overlay-applied")
    monkeypatch.setattr(fixture, "CONFIG_DIR", tmp_path / "resolved.conf.d")
    monkeypatch.setattr(fixture, "CONFIG_FILE", tmp_path / "resolved.conf.d/qualification.conf")
    monkeypatch.setattr(fixture, "LINK", "spopsq0")
    monkeypatch.setattr(fixture, "NAMESPACE", "spopsdnsq")

    def fake_run(argv):
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            return subprocess.CompletedProcess(argv, 3, "", "")
        if argv[:5] == ["/usr/sbin/ip", "-j", "link", "show", "dev"]:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv == ["/usr/sbin/ip", "netns", "list"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(fixture, "run", fake_run)
    monkeypatch.setattr(fixture, "snapshot", lambda: {"state": "changed"})
    assert fixture.cleanup() == 1
    assert work.exists()
    assert snapshot_file.exists()


def test_cleanup_retries_resolved_reload_after_overlay_removal(tmp_path, monkeypatch):
    work = tmp_path / "qualification"
    work.mkdir()
    snapshot_file = work / "snapshot.json"
    snapshot_file.write_text(json.dumps({"state": "same"}))
    marker = work / "resolved-overlay-applied"
    marker.write_text("applied")
    config_dir = tmp_path / "resolved.conf.d"
    config_dir.mkdir()
    config_file = config_dir / "qualification.conf"
    monkeypatch.setattr(fixture, "ROOT", work)
    monkeypatch.setattr(fixture, "COUNTERS", work / "counters.json")
    monkeypatch.setattr(fixture, "MODE", work / "mode")
    monkeypatch.setattr(fixture, "SNAPSHOT", snapshot_file)
    monkeypatch.setattr(fixture, "OVERLAY_MARKER", marker)
    monkeypatch.setattr(fixture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(fixture, "CONFIG_FILE", config_file)
    monkeypatch.setattr(fixture, "LINK", "spopsq0")
    monkeypatch.setattr(fixture, "NAMESPACE", "spopsdnsq")
    commands = []

    reload_attempts = 0

    def fake_run(argv):
        nonlocal reload_attempts
        commands.append(argv)
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            if argv[3] == "systemd-resolved.service":
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 3, "", "")
        if argv[:5] == ["/usr/sbin/ip", "-j", "link", "show", "dev"]:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv == ["/usr/sbin/ip", "netns", "list"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv == [
            "/usr/bin/systemctl",
            "reload-or-restart",
            "systemd-resolved.service",
        ]:
            reload_attempts += 1
            return subprocess.CompletedProcess(
                argv, 1 if reload_attempts == 1 else 0, "", ""
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(fixture, "run", fake_run)
    monkeypatch.setattr(fixture, "snapshot", lambda: {"state": "same"})
    assert fixture.cleanup(keep=True) == 1
    assert marker.exists()
    assert fixture.cleanup(keep=True) == 0
    assert reload_attempts == 2
    assert not marker.exists()


def test_cleanup_does_not_reload_when_overlay_was_never_written(tmp_path, monkeypatch):
    work = tmp_path / "qualification"
    work.mkdir()
    snapshot_file = work / "snapshot.json"
    snapshot_file.write_text(json.dumps({"state": "same"}))
    marker = work / "resolved-overlay-applied"
    marker.write_text("pending")
    config_dir = tmp_path / "resolved.conf.d"
    config_dir.mkdir()
    monkeypatch.setattr(fixture, "ROOT", work)
    monkeypatch.setattr(fixture, "COUNTERS", work / "counters.json")
    monkeypatch.setattr(fixture, "MODE", work / "mode")
    monkeypatch.setattr(fixture, "SNAPSHOT", snapshot_file)
    monkeypatch.setattr(fixture, "OVERLAY_MARKER", marker)
    monkeypatch.setattr(fixture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(fixture, "CONFIG_FILE", config_dir / "qualification.conf")
    monkeypatch.setattr(fixture, "LINK", "spopsq0")
    monkeypatch.setattr(fixture, "NAMESPACE", "spopsdnsq")
    commands = []

    def fake_run(argv):
        commands.append(argv)
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            return subprocess.CompletedProcess(argv, 3, "", "")
        if argv[:5] == ["/usr/sbin/ip", "-j", "link", "show", "dev"]:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv == ["/usr/sbin/ip", "netns", "list"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(fixture, "run", fake_run)
    monkeypatch.setattr(fixture, "snapshot", lambda: {"state": "same"})
    assert fixture.cleanup(keep=True) == 0
    assert not marker.exists()
    assert not any("reload-or-restart" in argv for argv in commands)


def test_cleanup_preserves_unexpected_runtime_overlay(tmp_path, monkeypatch):
    work = tmp_path / "qualification"
    work.mkdir()
    snapshot_file = work / "snapshot.json"
    snapshot_file.write_text(json.dumps({"state": "same"}))
    config_dir = tmp_path / "resolved.conf.d"
    config_dir.mkdir()
    config_file = config_dir / "qualification.conf"
    config_file.write_text("[Resolve]\nCache=no\n")
    monkeypatch.setattr(fixture, "ROOT", work)
    monkeypatch.setattr(fixture, "COUNTERS", work / "counters.json")
    monkeypatch.setattr(fixture, "MODE", work / "mode")
    monkeypatch.setattr(fixture, "SNAPSHOT", snapshot_file)
    monkeypatch.setattr(fixture, "OVERLAY_MARKER", work / "resolved-overlay-applied")
    monkeypatch.setattr(fixture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(fixture, "CONFIG_FILE", config_file)
    monkeypatch.setattr(fixture, "LINK", "spopsq0")
    monkeypatch.setattr(fixture, "NAMESPACE", "spopsdnsq")

    def fake_run(argv):
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            return subprocess.CompletedProcess(argv, 3, "", "")
        if argv[:5] == ["/usr/sbin/ip", "-j", "link", "show", "dev"]:
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv == ["/usr/sbin/ip", "netns", "list"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(fixture, "run", fake_run)
    monkeypatch.setattr(fixture, "snapshot", lambda: {"state": "same"})
    assert fixture.cleanup() == 1
    assert config_file.read_text() == "[Resolve]\nCache=no\n"
    assert work.exists()


@pytest.mark.parametrize(
    ("capability", "ask_pass", "message"),
    [
        ("dns_caching", None, "requires ASK_BECOME_PASS=1"),
        ("base", "1", "requires CAPABILITIES=dns_caching"),
    ],
)
def test_qualification_requires_explicit_scope_and_interactive_become(
    capability, ask_pass, message
):
    command = [
        "make",
        "qualify-dns",
        "ENV=lab",
        "INSTALLATION=example-a",
        "TARGET=node-01",
        f"CAPABILITIES={capability}",
    ]
    if ask_pass:
        command.append(f"ASK_BECOME_PASS={ask_pass}")
    result = subprocess.run(
        command, cwd=ROOT, text=True, capture_output=True, timeout=5
    )
    assert result.returncode == 2
    assert message in result.stderr
    assert "ansible-playbook" not in result.stdout + result.stderr


@pytest.mark.parametrize("option", ["CHECK=1", "TIME_ACTION=stage"])
def test_qualification_rejects_provision_only_options(option):
    result = subprocess.run(
        [
            "make",
            "qualify-dns",
            "ENV=lab",
            "INSTALLATION=example-a",
            "TARGET=node-01",
            "CAPABILITIES=dns_caching",
            "ASK_BECOME_PASS=1",
            option,
        ],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 2
    assert "does not support" in result.stderr
    assert "ansible-playbook" not in result.stdout + result.stderr


def test_qualification_refuses_to_prompt_without_a_terminal():
    result = subprocess.run(
        [
            "make",
            "qualify-dns",
            "ENV=lab",
            "INSTALLATION=example-a",
            "TARGET=node-01",
            "CAPABILITIES=dns_caching",
            "ASK_BECOME_PASS=1",
        ],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 2
    assert "Run from a terminal" in result.stderr
    assert "ansible-playbook" not in result.stdout + result.stderr


def test_dns_qualification_restores_dns_document_separately_from_readme():
    assert (ROOT / "docs/dns-caching.md").read_text().startswith(
        "# Host DNS caching\n"
    )
    assert (ROOT / "README.md").read_text().startswith("# SP-OPS\n")


def test_guarded_snapshot_allows_only_launcher_provision_and_qualification(
    tmp_path, monkeypatch
):
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o700)
    monkeypatch.setenv("SP_OPS_RUN_DIR", str(run_dir))
    for operation in ("provision", "qualify_dns"):
        monkeypatch.setenv("SP_OPS_OPERATION", operation)
        assert validation.provision_snapshot() == run_dir / "provision"

    monkeypatch.setenv("SP_OPS_OPERATION", "validate")
    with pytest.raises(validation.InvalidConfiguration, match="SP-OPS launcher"):
        validation.provision_snapshot()
