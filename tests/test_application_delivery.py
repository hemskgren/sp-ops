"""Focused data and certificate validation using temporary OpenSSL material."""

import os
import shutil
import subprocess
import getpass

import pytest
import yaml

from playbooks.action_plugins import sp_ops_validate as validation
from test_validation import ROOT, native, playbook_env, synthetic_installation, write


@pytest.fixture
def application(tmp_path):
    values = {
        "kind": "local",
        "hub_id": "example-hub",
        "instance": "example-instance",
        "target": "node-01",
        "repository": "https://example.test/owner/application.git",
        "checkout": "/srv/example-instance",
        "version": {"commit": "1" * 40},
    }
    write(tmp_path / "application.yml", yaml.safe_dump(values))
    return values


@pytest.mark.parametrize("kind", ["local", "regional"])
def test_application_selection_is_explicit(tmp_path, application, kind):
    application["kind"] = kind
    application["version"]["tag"] = "v1.0.0"
    write(tmp_path / "application.yml", yaml.safe_dump(application))
    assert validation.application_selection(tmp_path, "node-01") == application
    with pytest.raises(validation.InvalidConfiguration, match="target"):
        validation.application_selection(tmp_path, "node-02")


@pytest.mark.parametrize("field,value", [
    ("checkout", "/srv/../etc"),
    ("repository", "https://user:password@example.test/repo.git"),
    ("hub_id", "{{ lookup('pipe', 'false') }}"),
    ("version", {"commit": "main"}),
    ("version", {"tag": "v1"}),
])
def test_unsafe_application_selection(tmp_path, application, field, value):
    application[field] = value
    write(tmp_path / "application.yml", yaml.safe_dump(application))
    with pytest.raises(validation.InvalidConfiguration):
        validation.application_selection(tmp_path, "node-01")


def test_native_application_validation_requires_matching_target(tmp_path, application):
    external = tmp_path / "external"
    inventory = synthetic_installation(external, hosts={"node-01": {"ansible_host": "192.0.2.21"},
                                                        "node-02": {"ansible_host": "192.0.2.22"}})
    policy = yaml.safe_load((inventory / "group_vars/all.yml").read_text())
    policy["sp_ops_capabilities"] = {"application_checkout": True}
    write(inventory / "group_vars/all.yml", yaml.safe_dump(policy))
    write(inventory.parent / "application.yml", yaml.safe_dump(application))
    env = playbook_env(tmp_path, external, "node-01")
    env["SP_OPS_CAPABILITIES"] = "application_checkout"
    valid = native(ROOT, env)
    assert valid.returncode == 0, valid.stdout + valid.stderr
    invalid = native(ROOT, {**env, "SP_OPS_TARGET": "node-02"})
    assert invalid.returncode != 0 and "Application target must match" in invalid.stdout


def deployment_settings(application, kind="local"):
    application["kind"] = kind
    primary = {"path": "instance/.env", "settings": {"HUB_ID": application["hub_id"], "LAN_IP": "192.0.2.21"}}
    if kind == "local":
        primary["initialize"] = ["./initialize.sh", "--target", application["instance"], "192.0.2.21"]
    else:
        primary["source"] = "regional-initial.env"
    application["deployment"] = {
        "hub_id_key": "HUB_ID",
        "configuration": [primary, {"path": ".env", "settings": {"ENABLED": "false"}}],
        "commands": {"check": ["./compose.sh", application["instance"], "check"],
                     "preview": ["./compose.sh", application["instance"], "--dry-run", "up", "-d", "--build"],
                     "apply": ["./compose.sh", application["instance"], "up", "-d", "--build"],
                     "status": ["./compose.sh", application["instance"], "ps"]},
        "health": ["https://192.0.2.21:8443/health"],
    }
    return application


@pytest.mark.parametrize("kind", ["local", "regional"])
@pytest.mark.parametrize("separate_preview", [True, False])
def test_validate_deployment_and_private_source(tmp_path, application, kind, separate_preview):
    deployment_settings(application, kind)
    if not separate_preview:
        del application["deployment"]["commands"]["preview"]
    if kind == "regional":
        write(tmp_path / "regional-initial.env", "HUB_ID=example-hub\nLAN_IP=192.0.2.21\nTOKEN=fixture-credential\n")
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir(mode=0o700)
    validated = validation.application_deployment(application, tmp_path, snapshot, ["192.0.2.21"], initialize=True)
    assert validated["commands"] == application["deployment"]["commands"]
    assert validated["health"] == application["deployment"]["health"]
    assert validated["configuration"][0]["settings"][0] == {"key": "HUB_ID", "value": "example-hub"}
    if kind == "regional":
        assert (snapshot / "initial-config-0").stat().st_mode & 0o777 == 0o600
        assert "fixture-credential" not in str(validated)
        (tmp_path / "regional-initial.env").unlink()
        assert validation.application_deployment(application, tmp_path, snapshot, ["192.0.2.21"])


@pytest.mark.parametrize("case", ["shell", "wrong-instance", "template", "secret", "identity", "destination",
                                  "replace-identity", "replace-unknown",
                                  "traversal", "destructive", "different-preview", "missing-check"])
def test_reject_unsafe_deployment_data(tmp_path, application, case):
    deployment_settings(application)
    deployment = application["deployment"]
    if case == "shell":
        deployment["commands"]["apply"] = ["/bin/sh", "-c", "example-instance"]
    elif case == "wrong-instance":
        deployment["commands"]["apply"][1] = "different-instance"
    elif case == "template":
        deployment["commands"]["apply"].append("{{ lookup('pipe','false') }}")
    elif case == "secret":
        deployment["configuration"][0]["settings"]["ADMIN_TOKEN"] = "fixture-credential"
    elif case == "identity":
        deployment["configuration"][0]["settings"]["HUB_ID"] = "different-hub"
    elif case == "replace-identity":
        deployment["configuration"][0]["replace_settings"] = ["HUB_ID"]
    elif case == "replace-unknown":
        deployment["configuration"][0]["replace_settings"] = ["ADMIN_TOKEN"]
    elif case == "destination":
        deployment["health"] = ["https://192.0.2.22:8443/health"]
    elif case == "destructive":
        deployment["commands"]["apply"][-3:] = ["down", "--volumes"]
    elif case == "different-preview":
        deployment["commands"]["preview"].append("different-service")
    elif case == "missing-check":
        del deployment["commands"]["check"]
    else:
        deployment["configuration"][0]["path"] = "../instance/.env"
    with pytest.raises(validation.InvalidConfiguration):
        validation.application_deployment(application, tmp_path, tmp_path, ["192.0.2.21"])


@pytest.mark.parametrize("kind", ["local", "regional"])
def test_native_initialization_preserves_credentials_and_settings(tmp_path, application, kind):
    repo = tmp_path / "repo"
    repo.mkdir(mode=0o700)
    deployment_settings(application, kind)
    application["checkout"] = str(repo)
    if kind == "regional":
        write(tmp_path / "regional-initial.env", "HUB_ID=example-hub\nLAN_IP=192.0.2.21\nTOKEN=fixture-credential\n")
    write(repo / ".gitignore", ".env\n")
    script = write(repo / "initialize.sh", "#!/bin/sh\nset -eu\numask 077\n"
                   "test -z \"${APPLICATION_ROOT-}\"\ntest ! -e instance/.env\n"
                   "printf 'LAN_IP=192.0.2.21\\nTOKEN=fixture-credential\\n' > instance/.env\n")
    script.chmod(0o700)
    git_env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", str(repo), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.test", *args],
                                       env=git_env, text=True, timeout=15, umask=0o077).strip()

    git("init", "-q")
    git("add", ".gitignore", "initialize.sh")
    git("commit", "-qm", "fixture")
    git("remote", "add", "origin", application["repository"])
    application["version"]["commit"] = git("rev-parse", "HEAD")
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    (run / "provision").mkdir(mode=0o700)
    deployment = validation.application_deployment(application, tmp_path, run / "provision", ["192.0.2.21"], initialize=True)
    playbook = tmp_path / "test.yml"
    # Standard Ansible local execution of the actual initialization role against
    # a disposable Git checkout, never the managed host or controller config.
    env = {**os.environ, "ANSIBLE_ROLES_PATH": str(ROOT / "playbooks/roles"),
           "ANSIBLE_CONFIG": str(write(tmp_path / "ansible.cfg", "")), "SP_OPS_RUN_DIR": str(run),
           "ANSIBLE_HOME": str(tmp_path / "ansible"), "APPLICATION_ROOT": "/unexpected"}

    def execute(check=False):
        write(playbook, yaml.safe_dump([{"hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars": {"sp_ops_application": {key: value for key, value in application.items() if key != "deployment"},
                     "sp_ops_application_owner": getpass.getuser(), "sp_ops_application_deployment": deployment},
            "tasks": [{"ansible.builtin.include_role": {"name": "sp_ops_app_deploy", "tasks_from": "initialize.yml"}}]}]))
        command = [str(ROOT / ".venv/bin/ansible-playbook"), "-i", "localhost,", str(playbook)]
        return subprocess.run(command + (["--check"] if check else []), env=env, cwd=tmp_path,
                              capture_output=True, text=True, timeout=60)

    initialized = repo / "instance/.env"
    report = execute(check=True)
    assert report.returncode == 0, report.stdout + report.stderr
    assert not initialized.exists()
    applied = execute()
    assert applied.returncode == 0, applied.stdout + applied.stderr
    original = initialized.read_bytes()
    assert b"TOKEN=fixture-credential" in original and b"HUB_ID=example-hub" in original
    assert initialized.stat().st_mode & 0o777 == 0o600
    assert (repo / ".env").read_text() == "ENABLED=false\n"
    repeat = execute()
    assert repeat.returncode == 0 and "changed=0" in repeat.stdout, repeat.stdout + repeat.stderr
    assert initialized.read_bytes() == original
    primary = application["deployment"]["configuration"][0]
    public = {"PUBLIC_API_HOST": "api.example.test", "PUBLIC_API_URL": "https://api.example.test:8443",
              "PUBLIC_MQTT_HOST": "mqtt.example.test"}
    primary["settings"].update(public)
    primary["replace_settings"] = list(public)
    with initialized.open("a") as stream:
        for key in public:
            stream.write(f"{key}=\n")
    before_update = initialized.read_bytes()
    deployment = validation.application_deployment(application, tmp_path, run / "provision", ["192.0.2.21"], initialize=True)
    preview = execute(check=True)
    assert preview.returncode == 0 and initialized.read_bytes() == before_update
    applied_update = execute()
    assert applied_update.returncode == 0, applied_update.stdout + applied_update.stderr
    expected = original + b"".join(f"{key}={value}\n".encode() for key, value in public.items())
    assert initialized.read_bytes() == expected
    assert execute().returncode == 0
    assert initialized.read_bytes() == expected
    deployment["configuration"][0]["settings"][0]["value"] = "conflicting-hub"
    rejected = execute()
    assert rejected.returncode != 0 and initialized.read_bytes() == expected
    assert "fixture-credential" not in applied.stdout + repeat.stdout + rejected.stdout


@pytest.mark.parametrize(("separate_preview", "failure", "expected", "error"), [
    (True, None, ["check", "preview", "apply", "status"], None),
    (False, None, ["check", "apply", "status"], None),
    (True, "preview", ["check", "preview"], "preview command failed"),
    (False, "apply", ["check", "apply"], "apply command failed"),
    (False, "identity", ["check"], "did not confirm the approved identity"),
])
def test_native_application_commands_execute_in_order_and_stop_on_failure(
        tmp_path, separate_preview, failure, expected, error):
    reported_hub = "different-hub" if failure == "identity" else "example-hub"
    final = f'test "$2" != {failure}\n' if failure in {"preview", "apply"} else "exit 0\n"
    script = write(tmp_path / "compose.sh", "#!/bin/sh\nset -eu\n"
                   "test \"$DOCKER_HOST\" = unix:///var/run/docker.sock\n"
                   "test -z \"${DOCKER_CONTEXT-}\"\nprintf '%s\\n' \"$2\" >> trace\n"
                   f"printf 'Target:       example-instance\\nRole:         local\\nHub ID:       {reported_hub}\\nEnvironment:  %s/.env\\n' \"$PWD\"\n"
                   + final)
    script.chmod(0o700)
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_app_deploy/tasks/main.yml").read_text())
    task = next(item for item in tasks if item["name"] == "Run existing application deployment commands in order")
    task["ansible.builtin.include_tasks"] = str(ROOT / "playbooks/roles/sp_ops_app_deploy/tasks/command.yml")
    commands = {action: ["./compose.sh", "example-instance", action]
                for action in ("check", "preview", "apply", "status")}
    if not separate_preview:
        del commands["preview"]
    playbook = write(tmp_path / "command-test.yml", yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"sp_ops_application": {"checkout": str(tmp_path), "instance": "example-instance",
                                        "kind": "local", "hub_id": "example-hub"},
                 "sp_ops_application_deployment": {"commands": commands, "configuration": [{"path": ".env"}]}},
        "tasks": [task],
    }]))
    env = {**os.environ, "ANSIBLE_CONFIG": str(write(tmp_path / "ansible.cfg", "")),
           "ANSIBLE_HOME": str(tmp_path / "ansible"), "DOCKER_HOST": "tcp://unexpected.test:2375",
           "DOCKER_CONTEXT": "unexpected"}
    command = [str(ROOT / ".venv/bin/ansible-playbook"), "-i", "localhost,", str(playbook)]
    preview = subprocess.run(command + ["--check"], cwd=tmp_path, env=env,
                             capture_output=True, text=True, timeout=30)
    assert preview.returncode == 0 and not (tmp_path / "trace").exists(), preview.stdout + preview.stderr
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert (result.returncode == 0) == (error is None), result.stdout + result.stderr
    if error:
        assert error in result.stdout, result.stdout + result.stderr
    assert (tmp_path / "trace").read_text().splitlines() == expected


def test_git_checkout_preserves_ignored_runtime_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args, check=True):
        return subprocess.run(["/usr/bin/git", "-C", str(repo), "-c", "user.name=Fixture",
                               "-c", "user.email=fixture@example.test", *args],
                              check=check, capture_output=True, text=True, timeout=15)

    git("init", "-q")
    write(repo / ".gitignore", "runtime.env\n")
    (repo / "scripts").mkdir()
    executable = write(repo / "scripts/init.sh", "#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    git("add", ".gitignore", "scripts/init.sh")
    git("commit", "-qm", "initial")
    initial = git("rev-parse", "HEAD").stdout.strip()
    write(repo / "app.txt", "updated")
    git("add", "app.txt")
    git("commit", "-qm", "normal update")
    upgrade = git("rev-parse", "HEAD").stdout.strip()
    write(repo / "runtime.env", "tracked conflict")
    git("add", "-f", "runtime.env")
    git("commit", "-qm", "conflict")
    conflict = git("rev-parse", "HEAD").stdout.strip()
    git("checkout", "--detach", initial)
    write(repo / "runtime.env", "existing private runtime settings")
    tasks = yaml.safe_load((ROOT / "playbooks/roles/sp_ops_app_checkout/tasks/main.yml").read_text())
    task = next(item for item in tasks if item["name"] ==
                "Select the approved Git commit without overwriting ignored files")
    command = task["ansible.builtin.command"]["argv"][:-1]
    # Use the real checkout role under the group-writable login umask.
    destination = tmp_path / "clone"
    playbook = write(tmp_path / "checkout.yml", yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"sp_ops_application": {"repository": repo.as_uri(), "checkout": str(destination),
                                        "version": {"commit": initial}},
                 "sp_ops_application_owner": getpass.getuser()},
        "tasks": [{"ansible.builtin.include_role": {"name": "sp_ops_app_checkout"}}],
    }]))
    env = {**os.environ, "ANSIBLE_ROLES_PATH": str(ROOT / "playbooks/roles"),
           "ANSIBLE_CONFIG": str(write(tmp_path / "ansible.cfg", "")),
           "ANSIBLE_HOME": str(tmp_path / "ansible")}
    for attempt in ("create", "repair", "repeat"):
        result = subprocess.run([str(ROOT / ".venv/bin/ansible-playbook"), "-i", "localhost,", str(playbook)],
                                cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, umask=0o002)
        assert result.returncode == 0, result.stdout + result.stderr
        if attempt == "create":
            (destination / "scripts").chmod(0o775)
            (destination / "scripts/init.sh").chmod(0o775)
        elif attempt == "repair":
            assert (destination / "scripts").stat().st_mode & 0o777 == 0o755
            assert (destination / "scripts/init.sh").stat().st_mode & 0o777 == 0o755
            write(destination / "runtime.env", "existing runtime settings").chmod(0o660)
        else:
            assert "changed=0" in result.stdout, result.stdout
            assert (destination / "runtime.env").stat().st_mode & 0o777 == 0o660
            assert (destination / "runtime.env").read_text() == "existing runtime settings"
    metadata = destination / ".git"
    assert metadata.is_dir() and metadata.stat().st_mode & 0o022 == 0
    assert all(path.stat().st_mode & 0o022 == 0 for path in metadata.rglob("*"))
    subprocess.run([*command, upgrade], cwd=repo, check=True,
                   capture_output=True, timeout=15, umask=0o002)
    assert (repo / "runtime.env").read_text() == "existing private runtime settings"
    rejected = subprocess.run([*command, conflict], cwd=repo,
                              capture_output=True, timeout=15, umask=0o002)
    assert rejected.returncode != 0
    assert git("rev-parse", "HEAD").stdout.strip() == upgrade
    assert (repo / "runtime.env").read_text() == "existing private runtime settings"


def openssl(*args):
    subprocess.run(["/usr/bin/openssl", *map(str, args)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)


@pytest.fixture
def bundle(tmp_path):
    directory = tmp_path / "certificates"
    directory.mkdir(mode=0o700)
    (directory / "service").mkdir(mode=0o700)
    anchor = directory / "anchor.crt"
    root_key = tmp_path / "signer.key"
    openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", root_key, "-out", anchor)
    crt = directory / "service/service.crt"
    key = directory / "service/service.key"
    request = tmp_path / "request.csr"
    openssl("req", "-newkey", "ed25519", "-nodes", "-subj", "/CN=service",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
            "-addext", "subjectAltName=DNS:service.test,IP:192.0.2.21",
            "-keyout", key, "-out", request)
    openssl("x509", "-req", "-in", request, "-CA", anchor, "-CAkey", root_key,
            "-CAcreateserial", "-days", "1", "-copy_extensions", "copy", "-out", crt)
    key.chmod(0o600)
    shutil.copyfile(anchor, directory / "service/ca.crt")
    for certificate in (anchor, crt, directory / "service/ca.crt"):
        certificate.chmod(0o644)
    manifest = {"trust": "anchor.crt", "services": [{"certificate": "service/service.crt",
                 "key": "service/service.key", "trust_copy": "service/ca.crt",
                 "endpoints": ["service.test", "192.0.2.21"]}]}
    write(tmp_path / "certificates.yml", yaml.safe_dump(manifest))
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir(mode=0o700)
    return directory, root_key, manifest, snapshot


def test_certificate_bundle_validates_native_chain_and_pair(tmp_path, bundle):
    directory, _, _, snapshot = bundle
    files = validation.certificate_bundle(tmp_path, snapshot)
    assert {file["path"] for file in files} == {"anchor.crt", "service/service.crt",
                                               "service/service.key", "service/ca.crt"}
    for file in files:
        copy = snapshot / "certificate-files" / file["path"]
        assert copy.read_bytes() == (directory / file["path"]).read_bytes()
        assert copy.stat().st_mode & 0o777 == 0o600


def test_native_certificate_upload_checks_and_preserves_existing_material(tmp_path, application, bundle):
    source, _, _, snapshot = bundle
    files = validation.certificate_bundle(tmp_path, snapshot)
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    snapshot.rename(run / "provision")
    repo = tmp_path / "repo"
    repo.mkdir(mode=0o700)
    write(repo / ".gitignore", "*.crt\n*.key\n")

    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", str(repo), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.test", *args],
                                       text=True, timeout=15, umask=0o077).strip()

    git("init", "-q")
    git("add", ".gitignore")
    git("commit", "-qm", "fixture")
    git("remote", "add", "origin", application["repository"])
    application["checkout"] = str(repo)
    application["version"]["commit"] = git("rev-parse", "HEAD")
    playbook = write(tmp_path / "upload.yml", yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"sp_ops_application": application, "sp_ops_application_owner": getpass.getuser(),
                 "sp_ops_certificate_files": files, "sp_ops_certificate_directories": ["service"]},
        "tasks": [{"ansible.builtin.include_role": {"name": "sp_ops_app_certificates"}}],
    }]))
    env = {**os.environ, "ANSIBLE_ROLES_PATH": str(ROOT / "playbooks/roles"),
           "ANSIBLE_CONFIG": str(write(tmp_path / "ansible.cfg", "")), "SP_OPS_RUN_DIR": str(run),
           "ANSIBLE_HOME": str(tmp_path / "ansible")}

    def execute(check=False):
        command = [str(ROOT / ".venv/bin/ansible-playbook"), "-i", "localhost,", str(playbook)]
        return subprocess.run(command + (["--check"] if check else []), cwd=tmp_path, env=env,
                              capture_output=True, text=True, timeout=60)

    preview = execute(check=True)
    assert preview.returncode == 0 and not (repo / "service").exists(), preview.stdout + preview.stderr
    applied = execute()
    assert applied.returncode == 0, applied.stdout + applied.stderr
    for file in files:
        installed = repo / file["path"]
        assert installed.read_bytes() == (source / file["path"]).read_bytes()
        assert installed.stat().st_mode & 0o777 == int(file["mode"], 8)
    repeat = execute()
    assert repeat.returncode == 0 and "changed=0" in repeat.stdout, repeat.stdout + repeat.stderr
    conflicting = repo / "service/service.crt"
    conflicting.write_text("different certificate\n")
    original_key = (repo / "service/service.key").read_bytes()
    rejected = execute()
    assert rejected.returncode != 0 and conflicting.read_text() == "different certificate\n"
    assert (repo / "service/service.key").read_bytes() == original_key
    assert "BEGIN PRIVATE KEY" not in applied.stdout + repeat.stdout + rejected.stdout


@pytest.mark.parametrize("case, reason", [
    ("endpoint", "DNS SAN"), ("key-pair", "do not correspond"),
    ("ca-key", "non-CA"), ("appended-key", "exactly one"),
    ("path", "relative certificate path"), ("permissions", "restrictive permissions"),
    ("symlink", "safely"),
])
def test_certificate_bundle_rejects_unsafe_material(tmp_path, bundle, case, reason):
    directory, root_key, manifest, snapshot = bundle
    service = manifest["services"][0]
    key = directory / service["key"]
    if case == "endpoint":
        service["endpoints"] = ["wrong.test"]
    elif case == "key-pair":
        shutil.copyfile(root_key, key)
    elif case == "ca-key":
        service["certificate"] = "ca.crt"
        shutil.copyfile(directory / "anchor.crt", directory / "ca.crt")
        (directory / "ca.crt").chmod(0o644)
        shutil.copyfile(root_key, key)
    elif case == "appended-key":
        with key.open("ab") as stream:
            stream.write(root_key.read_bytes())
    elif case == "path":
        service["key"] = "../signer.key"
    elif case == "permissions":
        key.chmod(0o644)
    else:
        key.unlink()
        key.symlink_to(root_key)
    write(tmp_path / "certificates.yml", yaml.safe_dump(manifest))
    with pytest.raises(validation.InvalidConfiguration, match=reason):
        validation.certificate_bundle(tmp_path, snapshot)
