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
    # Exercise the actual staging write once, with a healthy incumbent that
    # differs from the intended source. The other cases check our decisions.
    if peer == "other.example.invalid":
        apply = run()
        assert apply.returncode == 0, apply.stdout + apply.stderr
        assert pending.read_text() == ("# BEGIN ANSIBLE MANAGED BLOCK\n"
                                       "server ntp.example.invalid\n# END ANSIBLE MANAGED BLOCK\n")
        assert existing.read_text() == "server other.example.invalid\n"
        assert list(source_dir.glob("*.sources")) == [existing]


def chrony_fixture(tmp_path, source_dir, commands, *, pools=(), servers=("ntp.example.invalid",), policy="explicit", migration=False):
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
                source = source.replace(f"| {executable} ", f"| {target} ")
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
        if migration:
            # Keep all task-side writes and restarts inside the disposable fixture.
            source = source.replace("path: /root", f"path: {tmp_path}/recovery")
            source = source.replace("dest: /etc/chrony/chrony.conf", f"dest: {tmp_path}/chrony.conf")
            source = source.replace("dest: /etc/chrony/sources.d/", f"dest: {source_dir}/")
            source = source.replace("'/etc/chrony/sources.d/09-sp-ops-warm.sources'", f"'{source_dir}/09-sp-ops-warm.sources'")
            source = source.replace("owner: root", f"owner: '{os.getuid()}'")
            source = source.replace("group: root", f"group: '{os.getgid()}'")
            source = source.replace("retries: 36", "retries: 1").replace("retries: 18", "retries: 1").replace("delay: 5", "delay: 0")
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
            text=True, capture_output=True, timeout=90 if migration else 40,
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
    for action in ("activate", "migrate"):
        rejected = run("-e", f"sp_ops_time_action={action}")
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
    pending = write(source_dir / "90-sp-ops.sources.pending", "# BEGIN ANSIBLE MANAGED BLOCK\n"
                    "pool ntp.example.invalid iburst\n# END ANSIBLE MANAGED BLOCK\n")
    options = ["-e", "sp_ops_time_action=activate"]
    if case == "ok":
        preview = run(*options, "--check")
        assert preview.returncode == 0 and not active.exists() and not reloads.exists(), preview.stdout + preview.stderr
    result = run(*options)
    if case in {"ok", "wrapper"}:
        assert result.returncode == 0, result.stdout + result.stderr
        assert active.read_bytes() == pending.read_bytes()
        if case == "ok":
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


@pytest.mark.parametrize("case", ["ok", "warm-failure", "restart-failure", "postverify-failure", "unsafe"])
def test_chrony_migration_uses_guarded_no_step_transaction(tmp_path, case):
    source_dir = tmp_path / "sources"
    source_dir.mkdir(mode=0o700)
    (tmp_path / "recovery").mkdir(mode=0o700)
    original = write(source_dir / "ubuntu.sources", "server old.example.invalid iburst\n")
    original_bytes = original.read_bytes()
    main = write(tmp_path / "chrony.conf", "sourcedir /run/chrony-dhcp\n"
                 "sourcedir /etc/chrony/sources.d\nrtcsync\nmakestep 1 3\n")
    if case == "unsafe":
        main.write_text(main.read_text() + "initstepslew 1 old.example.invalid\n")
    main_bytes = main.read_bytes()
    dhcp = write(tmp_path / "dhcp.sources", "server provider.example.invalid\n")
    log = tmp_path / "events"
    state = tmp_path / "state"
    # Model native command outputs and source selection; the real Ansible
    # tasks perform every file change, backup, branch and rollback.
    script = f'''#!/usr/bin/python3
import json, sys
from pathlib import Path
root = Path({str(tmp_path)!r})
source = root / 'sources'
config = root / 'chrony.conf'
state_path = root / 'state'
state = json.loads(state_path.read_text()) if state_path.exists() else {{'pid': 123, 'selected': 'old', 'step_disabled': False}}
case = {case!r}
name = Path(sys.argv[0]).name
args = sys.argv[1:]
def save(event):
    state_path.write_text(json.dumps(state))
    with (root / 'events').open('a') as log:
        log.write(event + '\\n')
if name == 'chronyd':
    if args == ['-v']:
        print('chronyd (chrony) version 4.8 (fixture)')
    elif args[:2] == ['-p', '-f']:
        if args[2] == '/dev/stdin':
            parsed = sys.stdin.read().strip()
            assert chr(92) + 'n' not in parsed
            print(parsed)
        else:
            path = config if args[2] == '/etc/chrony/chrony.conf' else Path(args[2])
            print(path.read_text().strip())
    else:
        sys.exit(6)
elif name == 'systemctl':
    if args[0] == 'is-active':
        pass
    elif args[0] == 'show':
        print(f"MainPID={{state['pid']}}\\nExecMainStartTimestamp=fixture")
    elif args[0] in ('restart', 'start'):
        assert 'makestep' not in config.read_text()
        assert state['step_disabled']
        state['pid'] += 1
        state['selected'] = 'new' if (source / '90-sp-ops.sources').exists() else 'old'
        save(args[0])
        if case == 'restart-failure' and args[0] == 'restart':
            sys.exit(1)
    elif args[0] == 'stop':
        save('stop')
    else:
        sys.exit(7)
elif name == 'chronyc':
    new = 'ntp.example.invalid'
    old = 'old.example.invalid'
    if args == ['makestep', '1', '0']:
        state['step_disabled'] = True
        save('disable-step')
        print('200 OK')
    elif args == ['reload', 'sources']:
        assert state['step_disabled']
        assert 'makestep' not in config.read_text()
        warm = source / '09-sp-ops-warm.sources'
        if warm.exists():
            assert all(line.endswith(' iburst noselect') for line in warm.read_text().splitlines())
        else:
            state['selected'] = 'old'
        save('reload')
        print('200 OK')
    elif args[-1:] == ['sourcestats']:
        if args[0] == '-N':
            print(f'{{old}},8,4,10,0,0,0')
            if case != 'warm-failure':
                print(f'{{new}},6,4,10,0,0,0')
        else:
            print('192.0.2.21,8,4,10,0,0,0\\n192.0.2.22,6,4,10,0,0,0')
    elif args[0] == 'sourcename':
        print(new if args[1] == '192.0.2.22' else old)
    elif args == ['selectopts', '192.0.2.22', '-noselect', '+prefer']:
        assert state['step_disabled'] and (source / 'ubuntu.sources').exists()
        save('prefer')
        print('200 OK')
    elif args == ['reselect']:
        assert state['step_disabled'] and (source / 'ubuntu.sources').exists()
        state['selected'] = 'new'
        save('reselect')
        print('200 OK')
    elif args[-1:] == ['tracking']:
        print('ABCD,192.0.2.21,3,1,0.00042,0,0,0,0,0,0,0,64,Normal')
    elif args[-1:] == ['sources']:
        selected = new if state['selected'] == 'new' else old
        print(f'^,*,{{selected}},2,6,377,20,0,0,0')
    elif args[0] == 'activity':
        bad = case == 'postverify-failure' and (source / '90-sp-ops.sources').exists()
        print(f'{{1 if bad else 0}} sources with unknown address')
    elif args[0] == 'waitsync':
        assert state['step_disabled']
    else:
        sys.exit(9)
elif name == 'timedatectl':
    print('Timezone=Etc/UTC\\nLocalRTC=no\\nNTPSynchronized=yes')
elif name == 'ps':
    print('/usr/sbin/chronyd -n -F 1')
elif name == 'date':
    print('4102444800')
elif name in ('getent', 'ip', 'resolvectl', 'readlink', 'sha256sum'):
    print('fixture')
else:
    sys.exit(8)
'''
    commands = {f"/usr/bin/{name}": script for name in
                ("systemctl", "chronyc", "timedatectl", "ps", "date", "getent", "resolvectl", "readlink", "sha256sum")}
    commands["/usr/sbin/chronyd"] = script
    commands["/usr/sbin/ip"] = script
    servers = ["another.example.invalid"] if case == "ok" else []
    run = chrony_fixture(tmp_path, source_dir, commands, pools=["ntp.example.invalid"],
                         servers=servers, migration=True)
    opts = ["-e", "sp_ops_time_action=migrate"]
    if case in {"ok", "unsafe"}:
        preview = run(*opts, "--check")
        assert not log.exists() and not state.exists()
        assert main.read_bytes() == main_bytes and original.read_bytes() == original_bytes
        assert list((tmp_path / "recovery").iterdir()) == []
        if case == "unsafe":
            assert preview.returncode != 0 and "qualified Ubuntu" in preview.stdout, preview.stdout + preview.stderr
            return
        assert preview.returncode == 0, preview.stdout + preview.stderr
    result = run(*opts)
    output = result.stdout + result.stderr
    assert dhcp.read_text() == "server provider.example.invalid\n"
    assert not (source_dir / "09-sp-ops-warm.sources").exists(), output
    events = log.read_text().splitlines()
    backups = list((tmp_path / "recovery").iterdir())
    assert len(backups) == 1 and (backups[0] / "chrony.conf").read_bytes() == main_bytes
    assert (backups[0] / original.name).read_bytes() == original_bytes
    assert backups[0].stat().st_mode & 0o777 == 0o700
    if case == "ok":
        assert result.returncode == 0, output
        assert events == ["disable-step", "reload", "prefer", "reselect", "restart"]
        assert not original.exists()
        assert (source_dir / "90-sp-ops.sources").read_text() == (
            "# BEGIN ANSIBLE MANAGED BLOCK\nserver another.example.invalid\n"
            "pool ntp.example.invalid iburst\n# END ANSIBLE MANAGED BLOCK\n")
        assert main.read_text().splitlines() == ["rtcsync", "sourcedir /etc/chrony/sources.d"]
        repeat = run(*opts)
        assert repeat.returncode == 0 and "changed=0" in repeat.stdout, repeat.stdout + repeat.stderr
        assert log.read_text().splitlines() == events
    else:
        assert result.returncode != 0 and "Previous configuration and synchronization" in output, output
        assert main.read_bytes() == main_bytes and original.read_bytes() == original_bytes
        assert not (source_dir / "90-sp-ops.sources").exists()
        if case == "warm-failure":
            assert events == ["disable-step", "reload", "reload"]
        else:
            assert events == ["disable-step", "reload", "prefer", "reselect", "restart", "stop", "start"]
