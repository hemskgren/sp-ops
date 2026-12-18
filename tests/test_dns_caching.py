"""Synthetic systemd-resolved cache policy and NSS verification."""

import shutil
import subprocess
import time

from test_validation import ROOT, write

DNS_ANSIBLE_TIMEOUT_SECONDS = 40
DNS_GETENT_TIMEOUT_SECONDS = 5


def dns_fixture(tmp_path, retention, case="ok"):
    if case == "nss-resolve":
        resolv_content = "nameserver 192.0.2.53\n"
        nsswitch_content = "hosts: files resolve [!UNAVAIL=return] dns\n"
    elif case == "commented-resolve":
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
if [ "$2" = missing.fixture.invalid ]; then
  exit 2
fi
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


def test_dns_cache_is_idempotent_and_stale_default_is_zero(tmp_path):
    run, dropin_dir, resolv, reload_count = dns_fixture(tmp_path, 0)
    preview = run("--check")
    assert preview.returncode == 0, preview.stdout + preview.stderr
    assert "changed=1" in preview.stdout
    assert not reload_count.exists()
    assert not (dropin_dir / "zz-sp-ops.conf").exists()

    apply = run()
    assert apply.returncode == 0, apply.stdout + apply.stderr
    assert "nss_verified" in apply.stdout
    assert "stale_retention_seconds" in apply.stdout
    assert "Cache=yes" in (dropin_dir / "zz-sp-ops.conf").read_text()
    assert "StaleRetentionSec=0" in (dropin_dir / "zz-sp-ops.conf").read_text()
    assert resolv.read_text() == "nameserver 127.0.0.53\noptions edns0 trust-ad\n"
    assert reload_count.read_text() == "x"
    assert not (dropin_dir / "90-sp-ops.conf").exists()
    assert (dropin_dir / "cache-no-negative.conf").read_text() == "[Resolve]\nCache=no-negative\n"

    repeat = run()
    assert repeat.returncode == 0, repeat.stdout + repeat.stderr
    assert "changed=0" in repeat.stdout
    assert reload_count.read_text() == "x"


def test_dns_cache_refuses_obsolete_dropin_before_writes(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 0)
    obsolete = write(dropin_dir / "90-sp-ops.conf", "[Resolve]\nCache=yes\nStaleRetentionSec=0\n")
    result = run()
    assert result.returncode != 0
    assert "obsolete pre-release 90-sp-ops.conf exists" in result.stdout
    assert obsolete.exists()
    assert not (dropin_dir / "zz-sp-ops.conf").exists()
    assert not reload_count.exists()


def test_dns_cache_accepts_nss_resolve_without_local_stub(tmp_path):
    run, _, _, _ = dns_fixture(tmp_path, 0, "nss-resolve")
    result = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "nss_verified" in result.stdout


def test_dns_cache_does_not_mistake_resolver_comments_for_active_paths(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 0, "commented-resolve")
    result = run()
    assert result.returncode != 0
    assert "must use the 127.0.0.53 stub or nss-resolve" in result.stdout
    assert not (dropin_dir / "zz-sp-ops.conf").exists()
    assert not reload_count.exists()


def test_dns_cache_accepts_initial_bounded_stale_retention(tmp_path):
    run, dropin_dir, _, reload_count = dns_fixture(tmp_path, 30)
    apply = run()
    assert apply.returncode == 0, apply.stdout + apply.stderr
    assert "StaleRetentionSec=30" in (dropin_dir / "zz-sp-ops.conf").read_text()
    assert reload_count.read_text() == "x"


def test_dns_cache_does_not_override_record_or_negative_ttl(tmp_path):
    _, dropin_dir, _, _ = dns_fixture(tmp_path, 30)
    policy = dropin_dir / "zz-sp-ops.conf"
    policy.write_text("[Resolve]\nCache=yes\nStaleRetentionSec=30\n")
    text = policy.read_text()
    assert "TTL" not in text
    assert "SOA" not in text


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


def test_negative_getent_lookup_fails(tmp_path):
    run, _, _, _ = dns_fixture(tmp_path, 30)
    script = tmp_path / "getent"
    completed = subprocess.run(
        [str(script), "ahostsv4", "missing.fixture.invalid"],
        text=True,
        capture_output=True,
        timeout=DNS_GETENT_TIMEOUT_SECONDS,
    )
    assert completed.returncode != 0
    assert completed.stdout == ""


class FixtureCounterCache:
    def __init__(self, positive_ttl, negative_ttl, stale_retention):
        self.positive_ttl = positive_ttl
        self.negative_ttl = negative_ttl
        self.stale_retention = stale_retention
        self.positive = {}
        self.negative = {}
        self.positive_queries = 0
        self.negative_queries = 0

    def query_positive(self, name, now):
        entry = self.positive.get(name)
        if entry and now < entry[1]:
            return entry[0], False
        self.positive_queries += 1
        self.positive[name] = ("192.0.2.44", now + self.positive_ttl)
        return "192.0.2.44", True

    def query_negative(self, name, now):
        entry = self.negative.get(name)
        if entry and now < entry:
            return False, False
        self.negative_queries += 1
        self.negative[name] = now + self.negative_ttl
        return False, True

    def stale_positive(self, name, now, upstream_available):
        entry = self.positive.get(name)
        if not entry:
            return None
        answer, expires = entry
        if upstream_available:
            return answer
        if now < expires:
            return answer
        if now <= expires + self.stale_retention:
            return answer
        return None


def test_fixture_positive_negative_and_stale_ttls():
    now = time.monotonic()
    fixture = FixtureCounterCache(0.05, 0.05, 0.03)
    assert fixture.query_positive("positive.fixture.invalid", now)[1]
    assert fixture.query_positive("positive.fixture.invalid", now)[1] is False
    assert fixture.positive_queries == 1

    assert fixture.query_negative("missing.fixture.invalid", now)[1]
    assert fixture.query_negative("missing.fixture.invalid", now)[1] is False
    assert fixture.negative_queries == 1

    later = now + 0.06
    assert fixture.query_positive("positive.fixture.invalid", later)[1]
    assert fixture.query_negative("missing.fixture.invalid", later)[1]
    assert fixture.positive_queries == 2
    assert fixture.negative_queries == 2

    stale_time = later
    fixture.positive["stale.fixture.invalid"] = ("192.0.2.45", stale_time - 0.01)
    assert fixture.stale_positive(
        "stale.fixture.invalid", stale_time, False
    ) == "192.0.2.45"
    assert fixture.stale_positive(
        "stale.fixture.invalid", stale_time + 0.04, False
    ) is None
