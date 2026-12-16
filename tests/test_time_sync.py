"""Chrony staging and runtime evidence without changing the local service."""

import os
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
              "sp_ops_installation": "example-a", "sp_ops_capabilities": {"time_sync": True}}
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
    source = (ROOT / "playbooks/roles/sp_ops_time_sync/tasks/main.yml").read_text()
    for executable, script in commands.items():
        path = write(tmp_path / Path(executable).name, script)
        path.chmod(0o700)
        source = source.replace(executable, str(path))
    source = source.replace("path: /etc/chrony/sources.d", f"path: {source_dir}")
    source = source.replace("src: /etc/chrony/sources.d", f"src: {source_dir}")
    source = source.replace("stat.uid == 0", f"stat.uid == {os.getuid()}")
    source = source.replace("    owner: root\n    group: root\n", "")
    write(tmp_path / "tasks.yml", source)
    play = write(tmp_path / "play.yml", """---
- hosts: localhost
  connection: ansible.builtin.local
  gather_facts: false
  vars:
    sp_ops_ntp_servers: [ntp.example.invalid]
  tasks:
    - ansible.builtin.import_tasks: tasks.yml
""")
    config = write(tmp_path / "ansible.cfg", "")

    def run(*options):
        return subprocess.run(
            [ROOT / ".venv/bin/ansible-playbook", "-i", "localhost,", play, *options],
            cwd=tmp_path, env={**os.environ, "ANSIBLE_CONFIG": str(config)},
            text=True, capture_output=True, timeout=30,
        )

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
