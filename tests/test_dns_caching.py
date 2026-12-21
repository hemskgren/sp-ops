"""Synthetic systemd-resolved cache policy and NSS verification."""

import base64
import shutil
import subprocess

import pytest
import yaml
from ansible.template import Templar, trust_as_template

from test_preflight import ansible_plugins  # noqa: F401
from test_validation import ROOT, write

DNS_ANSIBLE_TIMEOUT_SECONDS = 40


def dns_fixture(tmp_path, retention, case="ok"):
    if case == "commented-resolve":
        resolv_content = "# nameserver 127.0.0.53\nnameserver 192.0.2.53\n"
        nsswitch_content = "hosts: files dns # resolve\n"
    else:
        resolv_content = "nameserver 127.0.0.53\noptions edns0 trust-ad\n"
        nsswitch_content = "hosts: resolve [!UNAVAIL=return] dns files\n"
    resolv = write(tmp_path / "resolv.conf", resolv_content)
    nsswitch = write(tmp_path / "nsswitch.conf", nsswitch_content)
    dropin_dir = tmp_path / "resolved.conf.d"
    dropin_dir.mkdir(mode=0o755)
    write(dropin_dir / "cache-no-negative.conf", "[Resolve]\nCache=no-negative\n")
    reload_count = tmp_path / "reload-count"
    systemctl = write(tmp_path / "systemctl", f"""#!/bin/sh
if [ "$1" = is-active ]; then
  test "$2" = systemd-resolved.service
elif [ "$1" = reload-or-restart ]; then
  test "$2" = systemd-resolved.service
  if [ "{case}" = reload-failure ] && [ ! -f {reload_count}.restored ]; then
    touch {reload_count}.restored
    exit 1
  fi
  printf x >> {reload_count}
else
  exit 2
fi
""")
    resolvectl = write(tmp_path / "resolvectl", f"""#!/bin/sh
case "$1" in
      status)
        if [ "{case}" = status-drift ] && [ -f {reload_count} ]; then
          printf '%s\\n' 'Link 2 (eth0)' '  DNS Servers: 192.0.2.54' '  DNS Domain: corp.example'
        else
          printf '%s\\n' 'Link 2 (eth0)' '  DNS Servers: 192.0.2.53' '  DNS Domain: corp.example'
        fi
        ;;
  query) printf '%s\\n' 'localhost: 127.0.0.1' ;;
  statistics) printf '%s\\n' 'Cache' '  Current Cache Size: 4' '  Transactions: 12' ;;
  *) exit 2 ;;
esac
""")
    getent = write(tmp_path / "getent", """#!/bin/sh
test "$1" = ahostsv4 || exit 2
printf '%s\\n' '127.0.0.1 STREAM localhost'
""")
    cat_config = write(tmp_path / "systemd-analyze", f"""#!/bin/sh
test "$1" = cat-config && test "$2" = systemd/resolved.conf
LC_ALL=C cat "{dropin_dir}"/*.conf
if [ "{case}" = effective-failure ]; then
  printf '%s\\n' 'StaleRetentionSec=999'
fi
""")
    for path in (systemctl, resolvectl, getent, cat_config):
        path.chmod(0o700)

    role = tmp_path / "role"
    shutil.copytree(ROOT / "playbooks/roles/sp_ops_dns_caching", role)
    for task in role.joinpath("tasks").glob("*.yml"):
        source = task.read_text()
        replacements = {
            "/usr/bin/systemctl": str(systemctl),
            "/usr/bin/resolvectl": str(resolvectl),
            "/usr/bin/getent": str(getent),
            "/usr/bin/systemd-analyze": str(cat_config),
            "/etc/resolv.conf": str(resolv),
            "/etc/nsswitch.conf": str(nsswitch),
            "/etc/systemd/resolved.conf.d": str(dropin_dir),
        }
        for original, replacement in replacements.items():
            source = source.replace(original, replacement)
        source = source.replace("    owner: root\n    group: root\n", "")
        task.write_text(source)
    handler = write(
        tmp_path / "handler.yml",
        f"""---
- name: Reload or restart systemd-resolved
  ansible.builtin.command:
    argv: [{systemctl}, reload-or-restart, systemd-resolved.service]
  changed_when: true
""",
    )
    (role / "handlers").mkdir(exist_ok=True)
    shutil.copyfile(handler, role / "handlers/main.yml")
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
            text=True, capture_output=True, timeout=DNS_ANSIBLE_TIMEOUT_SECONDS,
        )

    return run, dropin_dir, resolv, reload_count


@pytest.mark.parametrize("retention", [0, 30])
def test_dns_policy_renders_only_approved_settings(ansible_plugins, retention):
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_dns_caching/tasks/main.yml").read_text())
    managed = next(task["ansible.builtin.copy"] for task in tasks
                   if task["name"] == "Configure the existing systemd-resolved cache")
    rendered = Templar(variables={"sp_ops_dns_stale_retention_seconds": retention}).template(
        trust_as_template(managed["content"]))
    assert managed["dest"] == "/etc/systemd/resolved.conf.d/zz-sp-ops.conf"
    assert rendered.splitlines() == ["[Resolve]", "Cache=yes", f"StaleRetentionSec={retention}"]


def test_dns_cache_refuses_obsolete_dropin_before_writes(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 0)
    obsolete = write(dropin_dir / "90-sp-ops.conf", "[Resolve]\nCache=yes\nStaleRetentionSec=0\n")
    result = run()
    assert result.returncode != 0
    assert "obsolete pre-release 90-sp-ops.conf exists" in result.stdout
    assert obsolete.exists()
    assert not (dropin_dir / "zz-sp-ops.conf").exists()
    assert not reload_count.exists()


def test_dns_cache_accepts_nss_resolve_without_local_stub(ansible_plugins):
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_dns_caching/tasks/main.yml").read_text())
    guard = next(task["ansible.builtin.assert"]["that"] for task in tasks
                 if task["name"] == "Require a supported systemd-resolved application resolver path")
    variables = {"sp_ops_dns_caching_resolv_before": {
        "content": base64.b64encode(b"nameserver 192.0.2.53\n").decode()},
        "sp_ops_dns_caching_nsswitch": {
        "content": base64.b64encode(b"hosts: files resolve [!UNAVAIL=return] dns\n").decode()}}
    assert Templar(variables=variables).evaluate_conditional(trust_as_template(guard[0]))


def test_dns_cache_does_not_mistake_resolver_comments_for_active_paths(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 0, "commented-resolve")
    result = run()
    assert result.returncode != 0
    assert "must use the 127.0.0.53 stub or nss-resolve" in result.stdout
    assert not (dropin_dir / "zz-sp-ops.conf").exists()
    assert not reload_count.exists()


def test_dns_cache_reloads_or_restarts_and_rolls_back_on_failure(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 30, "reload-failure")
    result = run()
    assert result.returncode != 0
    assert "restored and systemd-resolved was reloaded or" in result.stdout
    assert not (dropin_dir / "zz-sp-ops.conf").exists()
    assert reload_count.read_text() == "x"


def test_dns_cache_verification_failure_restores_exact_previous(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 30, "effective-failure")
    previous = dropin_dir / "zz-sp-ops.conf"
    previous.write_text("[Resolve]\nCache=no\nStaleRetentionSec=5\n")
    result = run()
    assert result.returncode != 0
    assert "does not contain the selected cache policy" in result.stdout
    assert previous.read_text() == "[Resolve]\nCache=no\nStaleRetentionSec=5\n"
    assert reload_count.read_text() == "xx"


def test_dns_cache_rolls_back_if_effective_link_dns_changes(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 30, "status-drift")
    previous = dropin_dir / "zz-sp-ops.conf"
    previous.write_text("[Resolve]\nCache=no\nStaleRetentionSec=5\n")
    result = run()
    assert result.returncode != 0
    assert "The DNS caching role changed" in result.stdout
    assert previous.read_text() == "[Resolve]\nCache=no\nStaleRetentionSec=5\n"
    assert reload_count.read_text() == "xx"
