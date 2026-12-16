"""Synthetic systemd-resolved cache policy and NSS verification."""

from pathlib import Path
import shutil
import subprocess

from test_validation import ROOT, write


def dns_fixture(tmp_path, retention):
    resolv = write(tmp_path / "resolv.conf", "nameserver 127.0.0.53\noptions edns0 trust-ad\n")
    dropin_dir = tmp_path / "resolved.conf.d"
    dropin_dir.mkdir(mode=0o755)
    reload_count = tmp_path / "reload-count"
    systemctl = write(tmp_path / "systemctl", """#!/bin/sh
test "$1" = is-active && test "$2" = systemd-resolved.service
""")
    resolvectl = write(tmp_path / "resolvectl", """#!/bin/sh
case "$1" in
  status) printf '%s\\n' 'Link 2 (eth0)' '  DNS Servers: 192.0.2.53' '  DNS Domain: corp.example' ;;
  statistics) printf '%s\\n' 'Cache' '  Current Cache Size: 4' '  Transactions: 12' ;;
  *) exit 2 ;;
esac
""")
    getent = write(tmp_path / "getent", """#!/bin/sh
test "$1" = ahostsv4 && test "$2" = localhost
printf '%s\\n' '127.0.0.1 STREAM localhost'
""")
    reload = write(tmp_path / "reload", f"""#!/bin/sh
printf x >> {reload_count}
""")
    for path in (systemctl, resolvectl, getent, reload):
        path.chmod(0o700)

    role = tmp_path / "role"
    shutil.copytree(ROOT / "playbooks/roles/sp_ops_dns_caching", role)
    for task in role.joinpath("tasks").glob("*.yml"):
        source = task.read_text()
        replacements = {
            "/usr/bin/systemctl": str(systemctl),
            "/usr/bin/resolvectl": str(resolvectl),
            "/usr/bin/getent": str(getent),
            "/etc/resolv.conf": str(resolv),
            "/etc/systemd/resolved.conf.d": str(dropin_dir),
        }
        for original, replacement in replacements.items():
            source = source.replace(original, replacement)
        source = source.replace("    owner: root\n    group: root\n", "")
        task.write_text(source)
    handler = role / "handlers/main.yml"
    handler.write_text(f"""---
- name: Reload systemd-resolved
  ansible.builtin.command:
    argv: [{reload},]
  when: not ansible_check_mode
  changed_when: true
""")

    play = write(tmp_path / "play.yml", f"""---
- hosts: localhost
  connection: ansible.builtin.local
  gather_facts: false
  vars:
    sp_ops_dns_stale_retention_seconds: {retention}
  tasks:
    - ansible.builtin.include_role:
        name: {role}
""")
    config = write(tmp_path / "ansible.cfg", "")

    def run(*options):
        return subprocess.run(
            [ROOT / ".venv/bin/ansible-playbook", "-i", "localhost,", play, *options],
            cwd=tmp_path, env={**__import__("os").environ, "ANSIBLE_CONFIG": str(config)},
            text=True, capture_output=True, timeout=40,
        )

    return run, dropin_dir, resolv, reload_count


def test_dns_cache_is_idempotent_and_stale_default_is_zero(tmp_path):
    run, dropin_dir, resolv, reload_count = dns_fixture(tmp_path, 0)
    preview = run("--check")
    assert preview.returncode == 0, preview.stdout + preview.stderr
    assert "changed=1" in preview.stdout
    assert not reload_count.exists()
    assert not (dropin_dir / "90-sp-ops.conf").exists()

    apply = run()
    assert apply.returncode == 0, apply.stdout + apply.stderr
    assert "nss_verified" in apply.stdout
    assert "stale_retention_seconds" in apply.stdout
    assert "Cache=yes" in (dropin_dir / "90-sp-ops.conf").read_text()
    assert "StaleRetentionSec=0" in (dropin_dir / "90-sp-ops.conf").read_text()
    assert resolv.read_text() == "nameserver 127.0.0.53\noptions edns0 trust-ad\n"
    assert reload_count.read_text() == "x"

    repeat = run()
    assert repeat.returncode == 0, repeat.stdout + repeat.stderr
    assert "changed=0" in repeat.stdout
    assert reload_count.read_text() == "x"


def test_dns_cache_accepts_initial_bounded_stale_retention(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 30)
    apply = run()
    assert apply.returncode == 0, apply.stdout + apply.stderr
    assert "StaleRetentionSec=30" in (dropin_dir / "90-sp-ops.conf").read_text()
    assert reload_count.read_text() == "x"


def test_dns_cache_does_not_override_record_or_negative_ttl(tmp_path):
    _, dropin_dir, _, _ = dns_fixture(tmp_path, 30)
    policy = dropin_dir / "90-sp-ops.conf"
    policy.write_text("[Resolve]\nCache=yes\nStaleRetentionSec=30\n")
    text = policy.read_text()
    assert "TTL" not in text
    assert "SOA" not in text
