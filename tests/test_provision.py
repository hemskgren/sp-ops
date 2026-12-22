"""Exercise the guarded role through its native module connection."""

import json
import shlex
import shutil
import subprocess

import pytest
import yaml
from ansible.template import Templar, trust_as_template
from ansible.parsing.vault import VaultLib, VaultSecret

from test_preflight import FIXTURE_REPLY, ansible_plugins, run_with_become_prompt, ssh_service  # noqa: F401
from test_validation import ROOT, playbook_env, synthetic_installation, write

MAKE = ["make", "provision", "ENV=lab", "INSTALLATION=example-a", "TARGET=node-01", "CAPABILITIES=base"]


@pytest.mark.parametrize(("selection", "policy", "reason"), [
    (["INSTALLATION="], {}, "explicit ENV, INSTALLATION"),
    (["TARGET="], {}, "explicit ENV, INSTALLATION"),
    (["CAPABILITIES="], {"base": True}, "explicit ENV, INSTALLATION"),
    (["CAPABILITIES=missing"], {}, "Unknown, blank or duplicate"),
    (["CAPABILITIES=baseline"], {"application_checkout": True}, "No host baseline capabilities"),
    (["CAPABILITIES=baseline"], {"base": True, "docker": True}, "firewall capability"),
    (["CAPABILITIES=baseline,base"], {"base": True}, "Unknown, blank or duplicate"),
    (["CAPABILITIES=base,git"], {"base": True, "git": True}, "Select one available capability or baseline"),
    (["CAPABILITIES=admin_access"], {"admin_access": True}, "unavailable"),
    (["CAPABILITIES=docker"], {"docker": True}, "firewall capability"),
    (["CAPABILITIES=application_checkout"], {"application_checkout": True}, "Cannot read application.yml"),
    (["CAPABILITIES=application_deploy"], {"application_deploy": True}, "Enable and independently apply Docker and firewall"),
    (["CAPABILITIES=git"], {}, "disabled in this installation"),
    ([], {}, "disabled in this installation"),
    (["TARGET=all"], {"base": True}, "Broad, empty and implicit targets"),
    (["TARGET=managed_hosts"], {"base": True}, "exact alias"),
    ([], {"base": True}, "unsafe SSH destination rejected"),
])
def test_rejected_provisioning_never_reaches_a_role(tmp_path, selection, policy, reason):
    external = tmp_path / "external"
    address = "127.0.0.1" if reason == "unsafe SSH destination rejected" else "192.0.2.21"
    inventory = synthetic_installation(external, hosts={"node-01": {"ansible_host": address}})
    enable(inventory, policy)
    env = playbook_env(tmp_path, external, "node-01")
    completed = subprocess.run(MAKE + selection, cwd=ROOT, env=env, text=True, capture_output=True, timeout=30)
    assert completed.returncode == 2 and reason in completed.stdout, completed.stdout + completed.stderr
    assert "Add the inspected host" not in completed.stdout
    assert "Install the ACL package" not in completed.stdout


def enable(inventory, policy):
    config = inventory / "group_vars/all.yml"
    with config.open("a") as stream:
        stream.write(f"sp_ops_capabilities: {str(policy).lower()}\n")


def test_docker_version_and_logging_policy_renders(ansible_plugins):
    role = ROOT / "playbooks/roles/sp_ops_docker/vars/main.yml"
    policy = yaml.safe_load(role.read_text())
    defaults = yaml.safe_load((role.parent.parent / "defaults/main.yml").read_text())
    templar = Templar(variables={**policy, **defaults})
    specs = templar.template(trust_as_template(policy["sp_ops_docker_package_specs"]))
    assert specs == [f"{name}={version}" for name, version in policy["sp_ops_docker_versions"].items()]
    options = policy["sp_ops_docker_daemon_policy"]["log-opts"]
    assert templar.template(trust_as_template(options["max-size"])) == "20m"
    assert templar.template(trust_as_template(options["max-file"])) == "5"


@pytest.mark.parametrize("routed, rejected", [("deny", False), ("disabled", False), ("allow", True)])
def test_ufw_status_checks_routed_policy(ansible_plugins, routed, rejected):
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_firewall/tasks/verify.yml").read_text())
    result = {"rc": 0, "stdout": f"Status: active\nDefault: deny (incoming), allow (outgoing), {routed} (routed)"}
    templar = Templar(variables={"sp_ops_firewall_effective": result})
    assert templar.evaluate_conditional(trust_as_template(tasks[0]["failed_when"])) is rejected


@pytest.mark.parametrize("family", ["iptables", "ip6tables"])
def test_application_ingress_chain_remains_default_deny(ansible_plugins, family):
    directory = ROOT / "playbooks/roles/sp_ops_firewall"
    policy = yaml.safe_load((directory / "vars/main.yml").read_text())
    task = next(t for t in yaml.safe_load((directory / "tasks/verify.yml").read_text())
                if t["name"] == "Verify exact Docker user-chain policy in both IP families")
    rule = ("-A DOCKER-USER -s 192.0.2.0/24 -o br-+ -p tcp -m conntrack "
            "--ctstate DNAT --ctorigdstport 443 --ctdir ORIGINAL -j RETURN")
    expected = policy["sp_ops_firewall_chain"][:-1] + ([rule] if family == "iptables" else []) + policy["sp_ops_firewall_chain"][-1:]
    variables = {**policy, **task["vars"], "item": {"binary": f"/usr/sbin/{family}"},
                 "sp_ops_firewall_application_rules": [rule]}
    variables = {k: trust_as_template(v) if isinstance(v, str) else v for k, v in variables.items()}
    for chain, rejected in [(expected, False), (expected[:-1], True),
                            (expected[:-1] + ["-A DOCKER-USER -j ACCEPT", expected[-1]], True)]:
        templar = Templar(variables={**variables, "sp_ops_firewall_chain_effective": {"rc": 0, "stdout_lines": chain}})
        assert templar.evaluate_conditional(trust_as_template(task["failed_when"])) is rejected


@pytest.mark.parametrize("prefix", ["ufw", "ufw6"])
def test_ufw_retry_accepts_only_owned_rollback_state(ansible_plugins, prefix):
    import base64

    directory = ROOT / "playbooks/roles/sp_ops_firewall"
    policy = yaml.safe_load((directory / "vars/main.yml").read_text())
    task = next(t for t in yaml.safe_load((directory / "tasks/configure.yml").read_text())
                if t["name"] == "Refuse existing kernel rules on an inactive firewall")
    chains = ["after-forward", "after-input", "after-logging-forward", "after-logging-input",
              "after-logging-output", "after-output", "before-forward", "before-input",
              "before-logging-forward", "before-logging-input", "before-logging-output", "before-output",
              "reject-forward", "reject-input", "reject-output", "track-forward", "track-input", "track-output"]
    lines = ["*filter", ":INPUT ACCEPT [7:8]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [9:10]",
             ":DOCKER-USER - [0:0]"]
    lines += [f":{prefix}-{chain} - [0:0]" for chain in chains]
    for direction in ("INPUT", "FORWARD", "OUTPUT"):
        for stage in ("before-logging", "before", "after", "after-logging", "reject", "track"):
            lines.append(f"-A {direction} -j {prefix}-{stage}-{direction.lower()}")
    lines += ["-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
              "-A DOCKER-USER -i docker0 -j RETURN", "-A DOCKER-USER -i br-+ -j RETURN",
              "-A DOCKER-USER -j DROP", "COMMIT"]
    for marker, extra, accepted in [(True, [], True), (False, [], False),
                                    (True, ["-A INPUT -j ACCEPT"], False)]:
        variables = {**policy, **task["vars"], "index": 0,
                     "item": {"stdout_lines": lines[:-1] + extra + lines[-1:],
                              "item": {"user_chain": prefix + "-user-input"}},
                     "sp_ops_firewall_before": {"results": [{"content": base64.b64encode(
                         b"# BEGIN SP-OPS Docker ingress" if marker else b"other").decode()}]}}
        variables = {k: trust_as_template(v) if isinstance(v, str) else v for k, v in variables.items()}
        templar = Templar(variables=variables)
        assert templar.evaluate_conditional(trust_as_template(task["ansible.builtin.assert"]["that"])) is accepted


@pytest.mark.parametrize("capability, transaction, accepted", [
    ("firewall", "Inst ufw (0.36 Ubuntu [all])", True),
    ("firewall", "Inst ufw [0.35] (0.36 Ubuntu [all])", False),
    ("firewall", "Remv unrelated [1.0]", False),
    ("docker", "Inst docker-ce [29.9] (29.10 Docker CE [amd64])", True),
    ("docker", "Inst unrelated [1.0] (2.0 Ubuntu [amd64])", False),
    ("docker", "Remv unrelated [1.0]", False),
])
def test_container_package_transaction_guards(ansible_plugins, capability, transaction, accepted):
    role = ROOT / f"playbooks/roles/sp_ops_{capability}"
    task = next(t for t in yaml.safe_load((role / "tasks/main.yml").read_text())
                if t["name"].startswith("Reject package removals" if capability == "docker" else
                                        "Reject removals"))
    variables = {f"sp_ops_{capability}_simulation": {"stdout": transaction, "stdout_lines": [transaction]}}
    if capability == "docker":
        variables.update(yaml.safe_load((role / "vars/main.yml").read_text()))
    conditions = task["ansible.builtin.assert"]["that"]
    if isinstance(conditions, str):
        conditions = [conditions]
    templar = Templar(variables=variables)
    assert all(templar.evaluate_conditional(trust_as_template(c)) for c in conditions) is accepted


@pytest.mark.parametrize("transaction, accepted", [
    ("Inst git (2.53 Ubuntu [amd64])\nConf git (2.53 Ubuntu [amd64])", True),
    ("Inst liberror-perl (0.17 Ubuntu [all])\nInst git-man (2.53 Ubuntu [all])\n"
     "Inst git (2.53 Ubuntu [amd64])\nConf liberror-perl (0.17 Ubuntu [all])\n"
     "Conf git-man (2.53 Ubuntu [all])\nConf git (2.53 Ubuntu [amd64])", True),
    ("Inst git (2.53 Ubuntu [amd64])\nInst unrelated (1.0 Ubuntu [amd64])", False),
    ("Inst git (2.53 Ubuntu [amd64])\nInst git-man [2.52] (2.53 Ubuntu [all])", False),
    ("Inst git (2.53 Ubuntu [amd64])\nRemv unrelated [1.0]", False),
    ("Inst git (2.53 Ubuntu [amd64])\nConf unrelated (1.0 Ubuntu [amd64])", False),
])
def test_git_package_transaction_guard(ansible_plugins, transaction, accepted):
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_git/tasks/main.yml").read_text())
    task = next(item for item in tasks[1]["block"] if item["name"] ==
                "Require only the approved Git package transaction")
    variables = {**task["vars"], "sp_ops_git_simulation": {"stdout": transaction,
                                                         "stdout_lines": transaction.splitlines()}}
    variables = {key: trust_as_template(value) if isinstance(value, str) else value
                 for key, value in variables.items()}
    templar = Templar(variables=variables)
    assert all(templar.evaluate_conditional(trust_as_template(c)) for c in task["ansible.builtin.assert"]["that"]) is accepted


@pytest.mark.parametrize("case", [
    "base-apply", "base-interactive", "base-root", "base-plan-reject", "base-route-drift", "base-no-python",
])
def test_provision_role_uses_guarded_ssh(ssh_service, tmp_path, case):
    route, public, _ = ssh_service
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={
        "node-01": {"ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user},
    })
    enable(inventory, {"base": True})
    (inventory.parent / "ssh").mkdir(mode=0o700)
    write(inventory.parent / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    checkout = role_fixture(tmp_path, route.port, case)
    env = playbook_env(tmp_path, external, "node-01")
    original = {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()}

    def run(*options):
        return subprocess.run(MAKE + list(options), cwd=checkout, env=env,
                              text=True, capture_output=True, timeout=45)

    state = tmp_path / "installed"
    if case == "base-interactive":
        status, output = run_with_become_prompt(checkout, MAKE + ["ASK_BECOME_PASS=1"], env)
        assert status == 0 and state.is_file(), output
    elif case in {"base-apply", "base-root"}:
        rejected = subprocess.run(
            ["/bin/sh", "playbooks/validate-local.sh", "provision"], cwd=checkout,
            env={**env, "SP_OPS_CAPABILITIES": "unknown"}, text=True, capture_output=True, timeout=30,
        )
        assert rejected.returncode == 2 and "Unknown, blank or duplicate" in rejected.stdout
        assert not state.exists() and not (tmp_path / "contacts").exists()
        preview = run("CHECK=1")
        assert preview.returncode == 0 and "changed=1" in preview.stdout, preview.stdout + preview.stderr
        assert not state.exists()
        applied = run()
        assert applied.returncode == 0 and state.read_text() == "one install", applied.stdout + applied.stderr
        repeat = run()
        assert repeat.returncode == 0 and "changed=1" not in repeat.stdout, repeat.stdout + repeat.stderr
        assert state.read_text() == "one install"
    else:
        errors = {
            "base-plan-reject": "must propose only installing",
            "base-route-drift": "destination changed after inspection",
            "base-no-python": "requires target Python",
        }
        rejected = run()
        assert rejected.returncode != 0 and errors[case] in rejected.stdout, rejected.stdout + rejected.stderr
        assert not state.exists()
    assert (tmp_path / "contacts").is_file()
    assert {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()} == original


def role_fixture(tmp_path, port, case):
    checkout = tmp_path / "checkout"
    shutil.copytree(ROOT / "playbooks", checkout / "playbooks", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(ROOT / "Makefile", checkout / "Makefile")
    (checkout / ".venv").symlink_to(ROOT / ".venv", target_is_directory=True)
    with (checkout / "playbooks/action_plugins/sp_ops_validate.py").open("a") as fixture:
        # Allow only the disposable loopback destination in the test copy.
        fixture.write(f"""

def resolve_destinations(hosts, effective):
    assert list(hosts) == ["node-01"]
    assert effective["node-01"].destination == "127.0.0.1"
    assert effective["node-01"].port == {port}
    if {case!r} in {{"base-route-drift", "base-transfer-drift"}} and Path({str(tmp_path / "simulated")!r}).exists():
        return []
    return [{{"host": "node-01", "destination": "127.0.0.1", "port": {port}, "addresses": ["127.0.0.1"]}}]
""")
    query = write(tmp_path / "dpkg-query", f"""#!/bin/sh
if test -f {shlex.quote(str(tmp_path / "installed"))}; then printf installed; else exit 1; fi
""")
    apt = write(tmp_path / "apt-get", f"""#!/bin/sh
test "$#" = 6 && test "$6" = acl || exit 3
if test "$1" = --simulate; then
    touch {shlex.quote(str(tmp_path / "simulated"))}
    printf '%s\\n' 'Inst acl (fixture)' 'Conf acl (fixture)'
    if test {case} = base-plan-reject; then printf '%s\\n' 'Inst unintended (fixture)'; fi
elif test "$1" = --assume-yes; then
    (set -C; printf '%s' 'one install' > {shlex.quote(str(tmp_path / "installed"))})
else
    exit 3
fi
""")
    for path in (query, apt):
        path.chmod(0o700)
    tasks = checkout / "playbooks/roles/sp_ops_base/tasks/main.yml"
    tasks.write_text(tasks.read_text().replace("/usr/bin/dpkg-query", str(query)).replace("/usr/bin/apt-get", str(apt)))
    return checkout


@pytest.mark.parametrize("case", ["base-root"])
def test_application_capability_dispatch(ssh_service, tmp_path, case):
    from test_application_delivery import deployment_settings

    route, public, _ = ssh_service
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={"node-01": {
        "ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user}})
    enable(inventory, {"application_checkout": True, "application_initialize": True})
    (inventory.parent / "ssh").mkdir(mode=0o700)
    write(inventory.parent / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    application = deployment_settings({"kind": "local", "hub_id": "example-hub",
        "instance": "example-instance", "target": "node-01", "checkout": "/srv/example-app",
        "repository": "https://example.test/owner/application.git", "version": {"commit": "1" * 40}})
    application["deployment"]["health"] = ["https://127.0.0.1:8443/health"]
    write(inventory.parent / "application.yml", yaml.safe_dump(application))
    checkout = role_fixture(tmp_path, route.port, case)
    for capability, role, task_file in [("application_checkout", "sp_ops_app_checkout", "main.yml"),
                                        ("application_initialize", "sp_ops_app_deploy", "initialize.yml")]:
        marker = tmp_path / capability
        write(checkout / f"playbooks/roles/{role}/tasks/{task_file}", yaml.safe_dump([{
            "name": "Verify selected application capability", "ansible.builtin.assert": {
                "that": [f"sp_ops_selected_capability == '{capability}'", "sp_ops_application.hub_id == 'example-hub'"]}},
            {"name": "Record selected role", "ansible.builtin.file": {"path": str(marker), "state": "touch", "mode": "0600"}}]))
        result = subprocess.run(MAKE + [f"CAPABILITIES={capability}"], cwd=checkout,
            env=playbook_env(tmp_path, external, "node-01"), text=True, capture_output=True, timeout=45)
        assert result.returncode == 0 and marker.exists(), result.stdout + result.stderr


@pytest.mark.parametrize("case", ["base-vault", "base-vault-wrong", "base-vault-unlock", "base-vault-agent"])
def test_vault_backup_become(ssh_service, tmp_path, case):
    route, public, _ = ssh_service
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={"node-01": {
        "ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user}})
    enable(inventory, {"backup_create": True, "docker": True, "firewall": True})
    installation = inventory.parent
    (installation / "ssh").mkdir(mode=0o700)
    write(installation / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    write(installation / "application.yml", yaml.safe_dump({
        "target": "node-01", "kind": "local", "hub_id": "example-hub", "instance": "unit-a",
        "repository": "https://example.test/owner/application.git", "checkout": "/srv/example-app",
        "version": {"commit": "1" * 40}}))
    write(installation / "backup.yml", yaml.safe_dump({"target": "node-01", "project": "example-app",
        "services": ["api"], "writers": ["api"], "volumes": {"data": ["main.db"]}}))
    credentials = tmp_path / "credentials"
    credentials.mkdir(mode=0o700)
    vault_key = "fixture-vault-unlock"
    write(credentials / "vault-password", vault_key if case != "base-vault-unlock" else "wrong-unlock")
    (installation / "credentials").mkdir(mode=0o700)
    password = FIXTURE_REPLY if case != "base-vault-wrong" else "wrong-sudo-fixture"
    secret = VaultSecret(vault_key.encode())
    encrypted = VaultLib([("default", secret)]).encrypt(yaml.safe_dump({"ansible_become_password": password}).encode(), secret)
    write(installation / "credentials/node-01.vault.yml", encrypted.decode())
    checkout = role_fixture(tmp_path, route.port, case)
    # Exercise the real backup selection, Vault, preflight and guarded Ansible
    # transport with an existing disposable role instead of application writes.
    role = checkout / "playbooks/roles/sp_ops_backup/tasks/main.yml"
    write(role, yaml.safe_dump([
        {"name": "Verify selected backup operation", "ansible.builtin.assert": {
            "that": "sp_ops_selected_capability == 'backup_create'"}},
        {"name": "Exercise the approved become path", "ansible.builtin.command": {
            "argv": [str(tmp_path / "apt-get"), "--assume-yes", "a", "b", "c", "d", "acl"]}}]))
    env = {**playbook_env(tmp_path, external, "node-01"), "CREDENTIALS_DIRECTORY": str(credentials)}
    if case == "base-vault-agent":
        env["SSH_AUTH_SOCK"] = str(tmp_path / "missing-agent")
    result = subprocess.run(MAKE + ["CAPABILITIES=backup_create", "BACKUP_ID=20260101t020000z", "VAULT_BECOME=1"],
                            cwd=checkout, env=env, text=True, capture_output=True, timeout=45)
    output = result.stdout + result.stderr
    assert password not in output and vault_key not in output
    if case == "base-vault":
        assert result.returncode == 0 and (tmp_path / "installed").is_file(), output
    else:
        assert result.returncode != 0 and not (tmp_path / "installed").exists(), output
        if case in {"base-vault-unlock", "base-vault-agent"}:
            assert not (tmp_path / "contacts").exists()


@pytest.mark.parametrize("case", [
    "base-transfer", "base-transfer-interactive", "base-transfer-interrupt", "base-transfer-drift",
])
def test_guarded_copy_and_template(ssh_service, tmp_path, case):
    route, public, _ = ssh_service
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={
        "node-01": {"ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user},
    })
    enable(inventory, {"base": True})
    (inventory.parent / "ssh").mkdir(mode=0o700)
    write(inventory.parent / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    checkout = role_fixture(tmp_path, route.port, case)
    destination = tmp_path / "copied.conf"
    rendered = tmp_path / "rendered.conf"
    template = write(tmp_path / "fixture.j2", "value={{ 6 * 7 }}\n")
    tasks = checkout / "playbooks/roles/sp_ops_base/tasks/main.yml"
    tasks.write_text(f"""---
- name: Copy a fixture
  ansible.builtin.copy:
    content: "fixture data"
    dest: "{destination}"
    mode: "0600"
  vars:
    ansible_remote_tmp: "{tmp_path / 'remote-tmp'}"

- name: Install a rendered fixture
  ansible.builtin.template:
    src: "{template}"
    dest: "{rendered}"
    mode: "0600"
  vars:
    ansible_remote_tmp: "{tmp_path / 'remote-tmp'}"
""")
    env = playbook_env(tmp_path, external, "node-01")

    def run(*options):
        return subprocess.run(MAKE + list(options), cwd=checkout, env=env,
                              text=True, capture_output=True, timeout=60)

    if case == "base-transfer-interactive":
        status, output = run_with_become_prompt(checkout, MAKE + ["ASK_BECOME_PASS=1"], env)
        assert status == 0, output
    else:
        preview = run("CHECK=1")
        assert preview.returncode == 0, preview.stdout + preview.stderr
        assert not destination.exists() and not rendered.exists()
        assert not (tmp_path / "transferred").exists()
        applied = run()
        if case in {"base-transfer-interrupt", "base-transfer-drift"}:
            assert applied.returncode != 0, applied.stdout + applied.stderr
            if case == "base-transfer-drift":
                assert "destination changed after inspection" in applied.stdout
            assert not destination.exists() and not rendered.exists()
            assert (tmp_path / "transferred").is_file()
            return
        assert applied.returncode == 0, applied.stdout + applied.stderr
        repeat = run()
        assert repeat.returncode == 0 and "changed=0" in repeat.stdout, repeat.stdout + repeat.stderr
    assert destination.read_text() == "fixture data"
    assert rendered.read_text() == "value=42\n"
    assert destination.stat().st_mode & 0o777 == rendered.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "transferred").is_file()


@pytest.mark.parametrize(("case", "scenario"), [
    ("base-root", "full"), ("base-apply", "subset"), ("base-plan-reject", "reject"),
    ("base-apply", "partial-failure"), ("base-interactive", "interactive"),
])
def test_baseline_native_orchestration(ssh_service, tmp_path, case, scenario):
    route, public, _ = ssh_service
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={"node-01": {
        "ansible_host": "127.0.0.1", "ansible_port": route.port, "ansible_user": route.user}})
    selected = ["base", "git", "time_sync", "dns_caching", "security_updates", "logging", "firewall", "docker"]
    if scenario in {"subset", "partial-failure", "interactive"}:
        selected = ["base", "git", "logging"]
    # Application and backup capabilities do not participate, even when enabled.
    enable(inventory, {**dict.fromkeys(reversed(selected), True), "fail2ban": False,
                       "application_deploy": True,
                       "backup_restore": True})
    with (inventory / "group_vars/all.yml").open("a") as config:
        config.write("sp_ops_firewall_allow_ssh_from_anywhere: true\n"
                     "sp_ops_ntp_policy: explicit\nsp_ops_ntp_pools: [time.example.test]\n"
                     "sp_ops_journal_max_use_mb: 384\n")
    (inventory.parent / "ssh").mkdir(mode=0o700)
    write(inventory.parent / "ssh/known_hosts", f"[127.0.0.1]:{route.port} {public}")
    checkout = role_fixture(tmp_path, route.port, case)
    # Reuse the guarded disposable Ansible connection and actual base role.
    # The other roles touch only synthetic files, never system paths.
    for capability in selected[1:]:
        destination = tmp_path / capability
        tasks = [{"name": f"Fixture {capability}", "ansible.builtin.file": {
            "path": str(destination), "state": "touch", "mode": "0600",
            "access_time": "preserve", "modification_time": "preserve"}}]
        if scenario == "partial-failure" and capability == "git":
            tasks = [{"name": "Reject fixture Git", "ansible.builtin.fail": {"msg": "fixture guard"}}]
        if capability == "time_sync":
            tasks.insert(0, {"name": "Verify baseline time action", "ansible.builtin.assert": {
                "that": ["sp_ops_time_action == 'verify'", "sp_ops_ntp_policy == 'explicit'",
                         "sp_ops_ntp_pools == ['time.example.test']"]}})
        if capability in {"dns_caching", "logging", "docker"}:
            expected = {
                "dns_caching": ["sp_ops_dns_stale_retention_seconds == 0"],
                "logging": ["sp_ops_journal_max_use_mb == 384"],
                "docker": ["sp_ops_docker_log_max_size_mb == 20", "sp_ops_docker_log_max_files == 5"],
            }
            tasks.insert(0, {"name": "Verify effective role defaults and overrides", "ansible.builtin.assert": {
                "that": expected[capability]}})
        if capability == "firewall":
            tasks.append({"name": "Simulate firewall preview state", "ansible.builtin.set_fact": {
                "sp_ops_firewall_package": {"stdout": "installed"},
                "sp_ops_firewall_status": {"stdout": "Status: {{ 'inactive' if ansible_check_mode else 'active' }}"},
                "sp_ops_firewall_rules": {"changed": False}}})
        write(checkout / f"playbooks/roles/sp_ops_{capability}/tasks/main.yml", yaml.safe_dump(tasks))
    original = {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()}
    env = playbook_env(tmp_path, external, "node-01")

    def run(*options):
        result = subprocess.run(MAKE + ["CAPABILITIES=baseline", *options], cwd=checkout,
                                env=env, text=True, capture_output=True, timeout=90)
        return result.returncode, result.stdout + result.stderr

    def outcome(output):
        report = output.split("TASK [Report baseline outcome]", 1)[1]
        return json.JSONDecoder().raw_decode(report[report.index('"msg": ') + len('"msg": '):])[0]

    if scenario in {"reject", "partial-failure"}:
        status, output = run()
        assert status != 0, output
        failed = "base" if scenario == "reject" else "git"
        assert f"Baseline stopped at {failed}" in output, output
        summary = outcome(output)
        assert summary["failed"] == [failed]
        assert summary["completed"] == ([] if failed == "base" else ["base"])
        assert summary["blocked"] == selected[selected.index(failed) + 1:]
        assert "Fixture logging" not in output and not (tmp_path / "logging").exists()
        assert (tmp_path / "installed").exists() == (failed == "git")
    elif scenario == "interactive":
        status, output = run_with_become_prompt(checkout, MAKE + ["CAPABILITIES=baseline", "ASK_BECOME_PASS=1"], env)
        assert status == 0 and FIXTURE_REPLY not in output, output
        assert (tmp_path / "installed").is_file() and (tmp_path / "logging").is_file()
        assert outcome(output)["completed"] == selected
    else:
        status, output = run("CHECK=1")
        assert status == 0, output
        assert not (tmp_path / "installed").exists()
        assert not any((tmp_path / capability).exists() for capability in selected[1:])
        if "docker" in selected:
            assert "Docker preview is blocked" in output and "Fixture docker" not in output, output
            assert outcome(output)["blocked"] == ["docker"]
        status, output = run()
        assert status == 0 and (tmp_path / "installed").is_file(), output
        assert all((tmp_path / capability).is_file() for capability in selected[1:])
        positions = [output.index(f"{capability}: starting") for capability in selected]
        assert positions == sorted(positions)
        summary = outcome(output)
        assert summary["failed"] == summary["blocked"] == []
        assert summary["completed"] == selected
        assert set(summary["skipped"]) == {"base", "git", "time_sync", "dns_caching", "security_updates", "logging", "fail2ban", "firewall", "docker"} - set(selected)
        status, output = run()
        assert status == 0 and "changed=0" in output and "changed=1" not in output, output
        assert "application_deploy: starting" not in output and "backup_restore: starting" not in output
    assert {p.relative_to(external): p.read_bytes() for p in external.rglob("*") if p.is_file()} == original
