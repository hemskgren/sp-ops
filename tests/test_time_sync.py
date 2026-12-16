"""Chrony staging and runtime evidence without changing the local service."""

import os
import shlex
from pathlib import Path
import subprocess

import pytest

from test_validation import ROOT, write
from playbooks.action_plugins import sp_ops_validate as validation


@pytest.mark.parametrize("servers", [
    None, [], ["ntp.example.invalid iburst"], ["ntp.example.invalid\nmakestep 1 3"],
    ["127.0.0.1"], ["::1"], ["localhost"], ["ntp.example.invalid", "NTP.example.invalid."],
])
def test_time_policy_rejects_missing_or_unsafe_sources(servers):
    values = {"sp_ops_schema_version": 1, "sp_ops_environment": "lab",
              "sp_ops_installation": "example-a", "sp_ops_capabilities": {"time_sync": True},
              "sp_ops_ntp_policy": "explicit"}
    if servers is not None:
        values["sp_ops_ntp_servers"] = servers
    with pytest.raises(validation.InvalidConfiguration):
        validation.validate_policy(values, "lab", "example-a", "time_sync")


@pytest.mark.parametrize(("peer", "reach", "age", "leap", "supported", "verified", "local_rtc"), [
    ("ntp.example.invalid", "377", "20", "Normal", True, True, "no"),
    ("other.example.invalid", "377", "20", "Normal", True, False, "no"),
    ("ntp.example.invalid", "0", "20", "Normal", True, False, "no"),
    ("ntp.example.invalid", "377", "900", "Normal", True, False, "no"),
    ("ntp.example.invalid", "377", "20", "Not synchronised", True, False, "no"),
    ("ntp.example.invalid", "377", "20", "Normal", False, False, "no"),
    ("ntp.example.invalid", "377", "20", "Normal", True, False, "yes"),
])
def test_time_role_stages_only_and_reports_live_evidence(tmp_path, peer, reach, age, leap, supported, verified, local_rtc):
    source_dir = tmp_path / "sources"
    source_dir.mkdir(mode=0o700)
    pending = source_dir / "90-sp-ops.sources.pending"
    existing = write(source_dir / "existing.sources", "server other.example.invalid\n")
    commands = {
        "/usr/bin/systemctl": "#!/bin/sh\ntest \"$*\" = 'is-active chrony.service'\n",
        "/usr/bin/timedatectl": f"#!/bin/sh\nprintf '%s\\n' 'Timezone=Etc/UTC' 'LocalRTC={local_rtc}'\n",
        "/usr/sbin/chronyd": "#!/bin/sh\ntest \"$1\" = '-p' || exit 1\n" +
        ("printf '%s\\n' 'sourcedir /etc/chrony/sources.d'\n" if supported else "printf '%s\\n' 'pool none.invalid'\n"),
        "/usr/bin/chronyc": "#!/bin/sh\ncase \"$3\" in\n"
        f"tracking) printf '%s\\n' 'ABCD,192.0.2.21,3,1,-0.00042,0,0,0,0,0,0,0,64,{leap}' ;;\n"
        f"sources) printf '%s\\n' '^,*,{peer},2,6,{reach},{age},0,0,0' ;;\n"
        "*) exit 1 ;;\nesac\n",
    }
    run = chrony_fixture(tmp_path, source_dir, commands)
    check = run("--check")
    assert not pending.exists()
    if local_rtc == "yes":
        assert check.returncode == 2 and "Prepare the host with a UTC timezone" in check.stdout
        return
    if not supported:
        assert check.returncode == 2 and "must use /etc/chrony/sources.d" in check.stdout
        return
    assert check.returncode == 0, check.stdout + check.stderr
    assert f'"synchronized_to_approved_source": {str(verified).lower()}' in check.stdout
    assert '"system_clock_offset_seconds": "-0.00042"' in check.stdout
    assert "changed=1" in check.stdout
    apply = run()
    assert apply.returncode == 0 and "changed=1" in apply.stdout, apply.stdout + apply.stderr
    assert "server ntp.example.invalid\n" in pending.read_text()
    repeat = run()
    assert repeat.returncode == 0 and "changed=0" in repeat.stdout, repeat.stdout + repeat.stderr
    assert existing.read_text() == "server other.example.invalid\n"
    assert list(source_dir.glob("*.sources")) == [existing]


def chrony_fixture(tmp_path, source_dir, commands, *, pools=(), servers=("ntp.example.invalid",), policy="explicit"):
    replacements = {}
    for executable, script in commands.items():
        path = write(tmp_path / Path(executable).name, script)
        path.chmod(0o700)
        replacements[executable] = str(path)
    for task in (ROOT / "playbooks/roles/sp_ops_time_sync/tasks").glob("*.yml"):
        source = task.read_text()
        for executable, target in replacements.items():
            if executable == "/usr/sbin/chronyd":
                source = source.replace(f"argv: [{executable},", f"argv: [{target},")
            else:
                source = source.replace(executable, target)
        source = source.replace("path: /etc/chrony/sources.d", f"path: {source_dir}")
        source = source.replace("paths: /etc/chrony/sources.d", f"paths: {source_dir}")
        source = source.replace("src: /etc/chrony/sources.d", f"src: {source_dir}")
        source = source.replace("'/etc/chrony/sources.d/90-sp-ops.sources'", f"'{source_dir}/90-sp-ops.sources'")
        source = source.replace("path: /etc/chrony/chrony.conf", f"path: {tmp_path}/chrony.conf")
        source = source.replace("src: /etc/chrony/chrony.conf", f"src: {tmp_path}/chrony.conf")
        source = source.replace("stat.uid == 0", f"stat.uid == {os.getuid()}")
        source = source.replace("item.uid == 0", f"item.uid == {os.getuid()}")
        source = source.replace("    owner: root\n    group: root\n", "")
        source = source.replace("        owner: root\n        group: root\n", "")
        write(tmp_path / task.name, source)
    play = write(tmp_path / "play.yml", f"""---
- hosts: localhost
  connection: ansible.builtin.local
  gather_facts: false
  vars:
    sp_ops_ntp_servers: {list(servers)}
    sp_ops_ntp_pools: {list(pools)}
    sp_ops_ntp_policy: {policy}
    sp_ops_time_action: {"stage" if policy == "explicit" else "verify"}
  tasks:
    - ansible.builtin.import_tasks: main.yml
""")
    config = write(tmp_path / "ansible.cfg", "")

    def run(*options):
        return subprocess.run(
            [ROOT / ".venv/bin/ansible-playbook", "-i", "localhost,", play, *options],
            cwd=tmp_path, env={**os.environ, "ANSIBLE_CONFIG": str(config)},
            text=True, capture_output=True, timeout=40,
        )

    return run


@pytest.mark.parametrize("policy", ["preserve", "provider"])
def test_retained_policy_never_stages_or_excludes_dhcp(tmp_path, policy):
    source_dir = tmp_path / "sources"
    source_dir.mkdir(mode=0o700)
    dhcp = write(source_dir / "dhcp.sources", "server provider.example.invalid\n")
    commands = {
        "/usr/bin/systemctl": "#!/bin/sh\ntest \"$*\" = 'is-active chrony.service'\n",
        "/usr/sbin/chronyd": "#!/bin/sh\nexit 9\n",
        "/usr/bin/timedatectl": "#!/bin/sh\nprintf '%s\\n' 'Timezone=Etc/UTC' 'LocalRTC=no'\n",
        "/usr/bin/chronyc": """#!/bin/sh
case "$3" in
tracking) printf '%s\n' 'ABCD,192.0.2.21,3,1,0,0,0,0,0,0,0,0,64,Normal' ;;
sources) printf '%s\n' '^,*,provider.example.invalid,2,6,377,20,0,0,0' ;;
*) exit 1 ;;
esac
""",
    }
    run = chrony_fixture(tmp_path, source_dir, commands, policy=policy, servers=[])
    result = run()
    assert result.returncode == 0 and "changed=0" in result.stdout, result.stdout + result.stderr
    assert '"synchronized": true' in result.stdout
    assert list(source_dir.iterdir()) == [dhcp]
    rejected = run("-e", "sp_ops_time_action=activate")
    assert rejected.returncode == 2 and list(source_dir.iterdir()) == [dhcp]


@pytest.mark.parametrize("case", [
    "ok", "wrapper", "wrapper-unsafe", "wrapper-multiple", "dhcp", "static", "step", "unknown", "unapproved", "rogue-file", "dns", "reload-failure",
])
def test_chrony_activation_isolated_and_retains_warmed_pool(tmp_path, case):
    source_dir = tmp_path / "sources"
    source_dir.mkdir(mode=0o700)
    seed = write(source_dir / "seed.sources", "pool ntp.example.invalid iburst\n")
    if case == "rogue-file":
        write(source_dir / "rogue.sources", "server other.example.invalid\n")
    dhcp_sources = tmp_path / "chrony-dhcp"
    dhcp_sources.mkdir()
    dhcp_file = write(dhcp_sources / "example.sources", "server other.example.invalid iburst\n")
    active = source_dir / "90-sp-ops.sources"
    extra = {
        "dhcp": f"sourcedir {dhcp_sources}\n",
        "static": "server another.example.invalid\n",
        "step": "makestep 1 3\n",
    }.get(case, "")
    write(tmp_path / "chrony.conf", "sourcedir /etc/chrony/sources.d\n" + extra)
    reloads = tmp_path / "reloads"
    daemon = "/usr/sbin/chronyd -n -F 1"
    main = "/bin/sh /usr/lib/systemd/scripts/chronyd-starter.sh -n -F 1" if case.startswith("wrapper") else daemon
    children = {
        "wrapper-unsafe": [f"{daemon} -f /tmp/other.conf"],
        "wrapper-multiple": [daemon, daemon],
    }.get(case, [daemon])
    commands = {
        "/usr/bin/systemctl": """#!/bin/sh
if [ "$1" = is-active ]; then exit 0; fi
printf '%s\n' 'MainPID=123' 'ExecMainStartTimestamp=fixture'
""",
        "/usr/bin/timedatectl": "#!/bin/sh\nprintf '%s\\n' 'Timezone=Etc/UTC' 'LocalRTC=no'\n",
        "/usr/bin/ps": (
            "#!/bin/sh\ncase \"$*\" in\n"
            f"'-p 123 -o args=') printf '%s\\n' '{main}' ;;\n"
            f"'--ppid 123 -o args=') printf '%s\\n' {shlex.join(children)} ;;\n"
            "*) exit 2 ;;\nesac\n"
        ),
        "/usr/bin/date": "#!/bin/sh\nprintf '%s\\n' 4102444800\n",
        "/usr/sbin/chronyd": "#!/bin/sh\nprintf '%s\\n' 'sourcedir /etc/chrony/sources.d'\n",
        "/usr/bin/getent": "#!/bin/sh\nexit " + ("2\n" if case == "dns" else "0\n"),
        "/usr/bin/chronyc": f"""#!/bin/sh
case "$1" in
activity) printf '%s\\n' '{1 if case == "unknown" else 0} sources with unknown address'; exit 0 ;;
reload)
    printf '%s\\n' reload >> {reloads}
    if [ "{case}" = reload-failure ] && [ "$(wc -l < {reloads})" = 1 ]; then exit 1; fi
    exit 0 ;;
esac
case "$3" in
tracking)
    addr=192.0.2.21
    if test -f {reloads}; then addr=192.0.2.22; fi
    printf '%s\\n' "ABCD,$addr,3,1,0,0,0,0,0,0,0,0,64,Normal" ;;
sources)
    printf '%s\\n' '^,*,ntp.example.invalid,2,6,377,20,0,0,0'
    if [ "{case}" = unapproved ]; then
        printf '%s\\n' '^,+,other.example.invalid,2,6,377,20,0,0,0'
    fi ;;
*) exit 1 ;;
esac
""",
    }
    run = chrony_fixture(tmp_path, source_dir, commands, pools=["ntp.example.invalid"], servers=[])
    stage = run()
    assert stage.returncode == 0, stage.stdout + stage.stderr
    options = ["-e", "sp_ops_time_action=activate"]
    if case in {"ok", "wrapper", "reload-failure"}:
        preview = run(*options, "--check")
        assert preview.returncode == 0 and not active.exists() and not reloads.exists(), preview.stdout + preview.stderr
    result = run(*options)
    if case in {"ok", "wrapper"}:
        assert result.returncode == 0, result.stdout + result.stderr
        assert active.read_bytes() == (source_dir / "90-sp-ops.sources.pending").read_bytes()
        repeat = run(*options)
        assert repeat.returncode == 0 and "changed=0" in repeat.stdout
        verify = run("-e", "sp_ops_time_action=verify")
        assert verify.returncode == 0 and "changed=0" in verify.stdout
        assert reloads.read_text() == "reload\n"
    else:
        assert result.returncode == 2, result.stdout + result.stderr
        assert not active.exists()
        if case == "reload-failure":
            assert reloads.read_text() == "reload\nreload\n"
            assert "Chrony activation failed" in result.stdout
        else:
            assert not reloads.exists()
            reason = {
                "wrapper-unsafe": "Cannot prove the running Chrony daemon",
                "wrapper-multiple": "Cannot prove the running Chrony daemon",
                "dhcp": "Chrony isolation requires one static source directory",
                "static": "Chrony isolation requires one static source directory",
                "step": "Chrony isolation requires one static source directory",
                "unknown": "No exclusive, healthy synchronization",
                "unapproved": "No exclusive, healthy synchronization",
                "rogue-file": "Require only explicitly approved server and pool directives",
                "dns": "Resolve approved time source names on the host",
            }[case]
            assert reason in result.stdout, result.stdout
    assert seed.read_text() == "pool ntp.example.invalid iburst\n"
    assert dhcp_file.read_text() == "server other.example.invalid iburst\n"
