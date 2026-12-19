"""Exercise the real archive, integrity and restore code with disposable state."""

import importlib.util
import io
import json
import os
import pwd
import sqlite3
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
import yaml

from playbooks.action_plugins import sp_ops_validate as validation
from test_validation import native, playbook_env, synthetic_installation, write

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('backup_state', ROOT / 'playbooks/roles/sp_ops_backup/files/backup_state.py')
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


@pytest.fixture
def scope(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, 'REMOTE_ROOT', tmp_path / 'remote')
    uid = os.getuid()
    checkout = tmp_path / 'application'
    checkout.mkdir(mode=0o700)
    settings = checkout / '.env'
    settings.write_text('HUB_ID=example-hub\nTOKEN=fixture-credential\n')
    settings.chmod(0o600)
    plan = {'id': '20260101t020000z', 'environment': 'lab', 'installation': 'example-a',
            'owner': pwd.getpwuid(uid).pw_name, 'project': 'example-project',
            'services': ['api', 'observations', 'monitor', 'broker', 'gateway', 'web'],
            'writers': ['api', 'observations', 'monitor', 'broker'], 'logs': [], 'include_logs': False,
            'source_retention': 1, 'storage_retention': 30,
            'volumes': {'primary': ['main.db'], 'reports': ['reports.db', 'legacy.db'],
                        'monitor': ['monitor.db']}, 'broker_state': {'broker': ['state.bin', 'security.json']},
            'application': {'kind': 'local', 'hub_id': 'example-hub', 'instance': 'unit-a',
                            'repository': 'https://example.test/owner/application.git', 'checkout': str(checkout),
                            'version': {'commit': '1' * 40}}, 'store': str(tmp_path / 'store')}
    volumes = {}
    for name, databases in plan['volumes'].items():
        path = tmp_path / name
        path.mkdir(mode=0o700)
        volumes[name] = {'path': path, 'labels': {'com.docker.compose.project': plan['project'],
                                                 'com.docker.compose.volume': name}}
        for database in databases:
            with sqlite3.connect(path / database) as db:
                db.execute('create table records (value text)')
                db.execute('insert into records values (?)', ('fixture',))
    broker = tmp_path / 'broker'
    broker.mkdir(mode=0o700)
    volumes['broker'] = {'path': broker, 'labels': {'com.docker.compose.project': plan['project'],
                                                     'com.docker.compose.volume': 'broker'}}
    (broker / 'state.bin').write_bytes(b'fixture persistent state')
    (broker / 'security.json').write_text('{}')
    (broker / 'runtime.key').write_text('fixture-excluded-key')
    (broker / 'runtime.conf').write_text('fixture-excluded-config')
    (checkout / 'firmware.zip').write_bytes(b'fixture-excluded-artifact')
    containers = [{'id': f'container-{name}', 'service': name, 'image': 'sha256:fixture', 'running': True, 'exit': 0}
                  for name in plan['services']]
    mounted = dict(zip(plan['writers'], ('primary', 'reports', 'monitor', 'broker')))
    for container in containers:
        service = container['service']
        container['mounts'] = ([{'Type': 'volume', 'Name': f"{plan['project']}_{mounted[service]}", 'RW': True}]
                               if service in mounted else [{'Type': 'bind', 'RW': False}])
    return plan, volumes, {'.env': settings}, containers


def make_archive(tmp_path, scope):
    plan, volumes, files, containers = scope
    directory = tmp_path / 'backup'
    directory.mkdir(mode=0o700)
    backup.write_state(directory / 'state.tar.gz', plan, volumes, containers)
    backup.write_checksums(directory, False, plan)
    for path in directory.iterdir():
        path.chmod(0o600)
    return directory


def test_backup_manifest_integrity_and_storage(tmp_path, scope):
    plan, _, _, _ = scope
    directory = make_archive(tmp_path, scope)
    checksums = backup.verify_artifacts(directory, plan)
    assert set(checksums) == {'state.tar.gz', 'manifest.json'}
    manifest = json.loads((directory / 'manifest.json').read_text())
    assert manifest['schema_version'] == 1 and manifest['volumes'] == plan['volumes']
    assert manifest['archives']['state.tar.gz']['sha256'] == checksums['state.tar.gz']
    assert 'fixture-credential' not in json.dumps(manifest)
    plan['expected_checksums'] = checksums
    assert 'stored and SHA-256 verified' in backup.publish(plan, directory)
    assert 'already stored' in backup.publish(plan, directory)
    stored = Path(plan['store']) / plan['id']
    assert stored.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in stored.iterdir())
    with (directory / 'state.tar.gz').open('ab') as stream:
        stream.write(b'corrupt')
    with pytest.raises(ValueError, match='checksum'):
        backup.verify_artifacts(directory, plan)


def test_native_restore_checksum_manifest(tmp_path, scope):
    plan, _, _, _ = scope
    directory = make_archive(tmp_path, scope)
    checksums = backup.verify_artifacts(directory, plan)
    receipt = directory / 'SHA256SUMS'
    expected = receipt.read_bytes()
    receipt.unlink()
    tasks = yaml.safe_load((ROOT / 'playbooks/roles/sp_ops_backup/tasks/backup_restore.yml').read_text())
    task = next(item for block in tasks if 'block' in block for item in block['block']
                if item['name'] == 'Stage the verified state checksum')
    task['ansible.builtin.copy'].pop('owner')
    task['ansible.builtin.copy'].pop('group')
    playbook = write(tmp_path / 'receipt.yml', yaml.safe_dump([{
        'hosts': 'localhost', 'connection': 'ansible.builtin.local', 'gather_facts': False,
        'vars': {'sp_ops_backup_local': {'stdout': json.dumps(checksums)},
                 'sp_ops_backup_restore_stage': {'path': str(directory)}},
        'tasks': [task],
    }]))
    env = {**os.environ, 'ANSIBLE_CONFIG': str(write(tmp_path / 'ansible.cfg', '')),
           'ANSIBLE_HOME': str(tmp_path / 'ansible')}
    result = subprocess.run([str(ROOT / '.venv/bin/ansible-playbook'), '-i', 'localhost,', str(playbook)],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, umask=0o077)
    assert result.returncode == 0, result.stdout + result.stderr
    assert receipt.read_bytes() == expected
    assert backup.verify_artifacts(directory, plan, state_only=True) == checksums


def retained_fixture(root, scope, backup_id, **changes):
    plan, volumes, files, containers = scope
    historical = {**plan, 'id': backup_id, **changes}
    folder = root / backup_id
    folder.mkdir(mode=0o700)
    backup.write_state(folder / 'state.tar.gz', historical, volumes, containers)
    backup.write_checksums(folder, False, historical)
    for path in folder.iterdir():
        path.chmod(0o600)
    return backup.verify_artifacts(folder, historical)


def test_storage_retention_preserves_only_verified_sets_and_history(tmp_path, scope):
    plan, _, _, _ = scope
    root = Path(plan['store'])
    root.mkdir(mode=0o700)
    older = '20250101t020000z'
    recent = '20251231t020000z'
    # Historical application revisions remain eligible for retention.
    retained_fixture(root, scope, older, application={**plan['application'], 'version': {'commit': '2' * 40}})
    recent_checksums = retained_fixture(root, scope, recent)
    checksums = retained_fixture(root, scope, plan['id'])
    retained_fixture(root, scope, 'different-install', installation='other')
    retained_fixture(root, scope, 'corrupt')
    (root / 'corrupt' / 'state.tar.gz').write_bytes(b'corrupt')
    retained_fixture(root, scope, 'extra-file')
    (root / 'extra-file' / 'unrelated.txt').write_text('preserve')
    (root / 'incomplete').mkdir(mode=0o700)
    (root / 'link').symlink_to(root / recent, target_is_directory=True)
    history = root / 'operations.jsonl'
    history.write_text('{"status":"success"}\n')
    plan['expected_checksums'] = checksums
    result = backup.retain_backups(root, plan, os.getuid(), 2)
    assert result['pruned'] == [older]
    assert result['retained'] == {recent: recent_checksums, plan['id']: checksums}
    assert result['skipped'] == 5
    assert not (root / older).exists()
    assert all((root / name).exists() for name in ('different-install', 'corrupt', 'extra-file', 'incomplete', 'link'))
    assert history.read_text() == '{"status":"success"}\n'


def test_source_retention_only_removes_matching_stored_backups(tmp_path, scope):
    plan, _, _, _ = scope
    root = tmp_path / 'source'
    root.mkdir(mode=0o700)
    matching = retained_fixture(root, scope, 'older-stored')
    retained_fixture(root, scope, 'source-only')
    retained_fixture(root, scope, 'mismatched')
    checksums = retained_fixture(root, scope, plan['id'])
    plan['expected_checksums'] = checksums
    destination = {plan['id']: checksums, 'older-stored': matching, 'mismatched': {}}
    result = backup.retain_backups(root, plan, os.getuid(), 1, destination)
    assert result['pruned'] == ['older-stored']
    assert not (root / 'older-stored').exists()
    assert all((root / name).exists() for name in (plan['id'], 'source-only', 'mismatched'))


def test_retention_rejects_failed_current_verification_before_removing_previous_backup(tmp_path, scope):
    plan, _, _, _ = scope
    root = tmp_path / 'retention'
    root.mkdir(mode=0o700)
    older = retained_fixture(root, scope, 'older')
    checksums = retained_fixture(root, scope, plan['id'])
    with pytest.raises(ValueError, match='changed before retention'):
        backup.retain_backups(root, {**plan, 'expected_checksums': older}, os.getuid(), 1)
    with pytest.raises(ValueError, match='not verified at the destination'):
        backup.retain_backups(root, {**plan, 'expected_checksums': checksums}, os.getuid(), 1, {})
    assert (root / 'older' / 'state.tar.gz').is_file()
    assert backup.verify_artifacts(root / plan['id'], plan) == checksums


def test_restore_replaces_only_selected_state(tmp_path, scope, monkeypatch):
    plan, volumes, files, _ = scope
    archive = make_archive(tmp_path, scope)
    original_settings = files['.env'].read_bytes()
    original_artifact = (files['.env'].parent / 'firmware.zip').read_bytes()
    destination = {}
    for name, source in volumes.items():
        location = tmp_path / f'restored-{name}'
        location.mkdir(mode=0o700)
        destination[name] = {**source, 'path': location}
        for path in backup.required_paths(plan, name):
            (location / path).write_bytes(b'old state')
    (destination['broker']['path'] / 'runtime.key').write_bytes(b'target-key')
    (destination['broker']['path'] / 'runtime.conf').write_bytes(b'target-config')
    (destination['primary']['path'] / 'main.db-wal').write_bytes(b'old WAL')
    (destination['primary']['path'] / 'main.db-shm').write_bytes(b'old SHM')
    monkeypatch.setattr(backup, 'project_containers', lambda plan: [{'service': service, 'running': False} for service in plan['services']])
    monkeypatch.setattr(backup, 'project_volumes', lambda plan: destination)
    monkeypatch.setattr(backup, 'verify_consumers', lambda *args: None)
    monkeypatch.setattr(backup, 'docker', lambda *args: '')
    assert 'no destination changes' in backup.restore(plan, archive, check=True)
    assert files['.env'].read_bytes() == original_settings
    assert (destination['primary']['path'] / 'main.db').read_bytes() == b'old state'
    assert 'Services remain stopped' in backup.restore(plan, archive)
    assert files['.env'].read_bytes() == original_settings
    assert files['.env'].stat().st_mode & 0o777 == 0o600
    for name, source in volumes.items():
        for path in backup.required_paths(plan, name):
            assert (destination[name]['path'] / path).read_bytes() == (source['path'] / path).read_bytes()
    assert (destination['broker']['path'] / 'runtime.key').read_bytes() == b'target-key'
    assert (destination['broker']['path'] / 'runtime.conf').read_bytes() == b'target-config'
    assert (files['.env'].parent / 'firmware.zip').read_bytes() == original_artifact
    assert not (destination['primary']['path'] / 'main.db-wal').exists()
    assert not (destination['primary']['path'] / 'main.db-shm').exists()
    monkeypatch.setattr(backup, 'project_containers', lambda plan: [{'service': 'api', 'running': True}])
    with pytest.raises(ValueError, match='Stop the application'):
        backup.restore(plan, archive)


@pytest.mark.parametrize('name', ['../escape', '/absolute', 'volumes/primary/../../escape'])
def test_reject_unsafe_archive_members(tmp_path, scope, name):
    plan, _, _, _ = scope
    archive = tmp_path / 'unsafe.tar.gz'
    with tarfile.open(archive, 'w:gz') as bundle:
        entry = tarfile.TarInfo(name)
        entry.size = 1
        bundle.addfile(entry, io.BytesIO(b'x'))
    with pytest.raises(ValueError, match='unsafe path'):
        backup.inspect_state(archive, plan, tmp_path)
    assert not (tmp_path / 'escape').exists()


def test_exclude_unrelated_database_and_reject_wrong_identity(tmp_path, scope):
    plan, volumes, _, _ = scope
    with sqlite3.connect(volumes['primary']['path'] / 'extra.db') as db:
        db.execute('create table records (value text)')
    directory = make_archive(tmp_path, scope)
    stage = tmp_path / 'stage'
    stage.mkdir()
    backup.inspect_state(directory / 'state.tar.gz', plan, stage)
    backup.check_databases(stage, plan)
    assert not (stage / 'volumes/primary/extra.db').exists()
    assert not (stage / 'volumes/broker/runtime.key').exists()
    assert not (stage / 'volumes/broker/runtime.conf').exists()
    assert not (stage / 'files').exists()
    with pytest.raises(ValueError, match='identity'):
        backup.inspect_state(directory / 'state.tar.gz', {**plan, 'installation': 'other'})


def test_selected_volume_consumers_ignore_unrelated_mounts(scope, monkeypatch):
    plan, volumes, _, _ = scope
    containers = [{'id': 'approved', 'running': True, 'mounts': [
        {'Type': 'volume', 'Name': f"{plan['project']}_{name}"} for name in volumes
    ] + [{'Type': 'bind', 'Source': '/unrelated/certs', 'RW': False},
         {'Type': 'volume', 'Name': 'unselected-artifacts'}]}]
    monkeypatch.setattr(backup, 'docker', lambda *args: 'approved')
    backup.verify_consumers(plan, containers, volumes)
    monkeypatch.setattr(backup, 'docker', lambda *args: 'approved\nforeign')
    with pytest.raises(ValueError, match='another Compose project'):
        backup.verify_consumers(plan, containers, volumes)


def test_writers_match_selected_writable_volume_consumers(scope):
    plan, _, _, containers = scope
    backup.verify_writers(plan, containers)
    with pytest.raises(ValueError, match='Declared writers'):
        backup.verify_writers({**plan, 'writers': plan['writers'][:-1]}, containers)
    with pytest.raises(ValueError, match='Declared writers'):
        backup.verify_writers({**plan, 'writers': plan['writers'] + ['web']}, containers)
    # A running stateless service accessing data read-only is not a writer.
    web = next(c for c in containers if c['service'] == 'web')
    web['mounts'].append({'Type': 'volume', 'Name': f"{plan['project']}_primary", 'RW': False})
    backup.verify_writers(plan, containers)
    web['mounts'][-1]['RW'] = True
    with pytest.raises(ValueError, match='Declared writers'):
        backup.verify_writers(plan, containers)


def test_restore_failure_rolls_back_only_selected_files(tmp_path, scope, monkeypatch):
    plan, volumes, files, _ = scope
    archive = make_archive(tmp_path, scope)
    stage = tmp_path / 'stage'
    stage.mkdir()
    backup.inspect_state(archive / 'state.tar.gz', plan, stage)
    before = {}
    for name, entry in volumes.items():
        for path in backup.required_paths(plan, name):
            target = entry['path'] / path
            target.write_bytes(b'original state')
            before[target] = target.read_bytes()
    before[files['.env']] = files['.env'].read_bytes()
    key = volumes['broker']['path'] / 'runtime.key'
    before[key] = key.read_bytes()
    rename = Path.rename
    applied = 0

    def fail_second_replacement(source, target):
        nonlocal applied
        if source.name.startswith('new-'):
            applied += 1
            if applied == 2:
                raise OSError('synthetic replacement failure')
        return rename(source, target)

    monkeypatch.setattr(Path, 'rename', fail_second_replacement)
    with pytest.raises(OSError, match='synthetic replacement failure'):
        backup.replace_state(stage, plan, volumes)
    assert applied == 2 and all(path.read_bytes() == value for path, value in before.items())
    assert all(not list(entry['path'].glob('.sp-ops-restore-*')) for entry in volumes.values())


def test_failed_capture_resumes_writers(tmp_path, scope, monkeypatch):
    plan, volumes, files, containers = scope
    parent = backup.remote_parent(plan)
    parent.mkdir(parents=True)
    monkeypatch.setattr(backup, 'check_create', lambda plan: (containers, volumes))
    monkeypatch.setattr(backup, 'project_volumes', lambda plan: volumes)
    monkeypatch.setattr(backup, 'verify_consumers', lambda *args: None)
    operations = []
    running = True

    def docker(operation, *args):
        nonlocal running
        operations.append(operation)
        ids = args[2:] if operation == 'stop' else args
        assert set(ids) == {c['id'] for c in containers if c['service'] in plan['writers']}
        running = operation == 'start'

    monkeypatch.setattr(backup, 'docker', docker)
    monkeypatch.setattr(backup, 'project_containers', lambda plan: [
        {**c, 'running': running or c['service'] not in plan['writers']} for c in containers])
    monkeypatch.setattr(backup, 'write_state', lambda *args: (_ for _ in ()).throw(ValueError('capture failed')))
    with pytest.raises(ValueError, match='capture failed'):
        backup.create(plan)
    assert operations == ['stop', 'start'] and running
    assert not (parent / plan['id']).exists()


def test_capture_resumes_services_and_separates_logs(tmp_path, scope, monkeypatch):
    plan, volumes, files, containers = scope
    plan['include_logs'] = True
    parent = backup.remote_parent(plan)
    parent.mkdir(parents=True)
    monkeypatch.setattr(backup, 'check_create', lambda plan: (containers, volumes))
    monkeypatch.setattr(backup, 'project_volumes', lambda plan: volumes)
    monkeypatch.setattr(backup, 'verify_consumers', lambda *args: None)
    operations = []
    running = True

    def docker(operation, *args):
        nonlocal running
        operations.append(operation)
        ids = args[2:] if operation == 'stop' else args
        assert set(ids) == {c['id'] for c in containers if c['service'] in plan['writers']}
        running = operation == 'start'

    def logs(command, stdout, **kwargs):
        assert command[3] == 'logs'
        stdout.write(b'synthetic log\n')

    monkeypatch.setattr(backup, 'docker', docker)
    monkeypatch.setattr(backup, 'project_containers', lambda plan: [
        {**c, 'running': running or c['service'] not in plan['writers']} for c in containers])
    monkeypatch.setattr(backup.subprocess, 'run', logs)
    assert 'original services resumed' in backup.create(plan)
    assert operations == ['stop', 'start']
    bundle = parent / plan['id']
    assert set(backup.verify_artifacts(bundle, plan)) == {'state.tar.gz', 'logs.tar.gz', 'manifest.json'}
    with tarfile.open(bundle / 'logs.tar.gz') as logs_archive:
        assert set(logs_archive.getnames()) == {f'containers/{name}.log' for name in plan['services']}
    with tarfile.open(bundle / 'state.tar.gz') as state_archive:
        assert not any(name.startswith('containers/') for name in state_archive.getnames())
    assert bundle.stat().st_mode & 0o777 == 0o700


def test_versioned_private_jsonl_reporting(tmp_path, scope):
    plan, _, _, _ = scope
    directory = make_archive(tmp_path, scope)
    plan['expected_checksums'] = backup.verify_artifacts(directory, plan)
    backup.publish(plan, directory)
    backup.report(plan, 'publish', time.monotonic())
    backup.report(plan, 'publish', time.monotonic(), 'Backup checksum mismatch.')
    report = Path(plan['store']) / 'operations.jsonl'
    success, failure = (json.loads(line) for line in report.read_text().splitlines())
    assert success['schema_version'] == 1 and success['operation'] == 'backup_store'
    assert success['status'] == 'success' and success['integrity_verified'] is True
    assert success['archive_size_bytes'] == (directory / 'state.tar.gz').stat().st_size
    assert success['timestamp'].endswith('Z') and success['duration_seconds'] >= 0
    assert failure['status'] == 'failure' and failure['integrity_verified'] is False
    assert failure['failure'] == 'Backup checksum mismatch.'
    assert report.stat().st_mode & 0o777 == 0o600
    assert 'fixture-credential' not in report.read_text()


def test_backup_selection_rejects_traversal_and_unrelated_files(tmp_path, scope):
    plan, _, _, _ = scope
    external = {key: plan[key] for key in ('project', 'services', 'writers', 'volumes', 'broker_state')}
    external['target'] = 'node-01'
    file = tmp_path / 'backup.yml'
    file.write_text(yaml.safe_dump(external))
    file.chmod(0o600)
    selected = validation.backup_selection(tmp_path, 'node-01')
    assert selected['volumes'] == plan['volumes']
    assert (selected['source_retention'], selected['storage_retention']) == (1, 30)
    file.write_text(yaml.safe_dump({**external, 'source_retention': 3, 'storage_retention': 12}))
    selected = validation.backup_selection(tmp_path, 'node-01')
    assert (selected['source_retention'], selected['storage_retention']) == (3, 12)
    for edit in ({'volumes': {'primary': ['../outside']}}, {'files': ['.env']}, {'broker_state': {'broker': ['runtime.key']}}, {'services': ['api', 'api']}, {'writers': ['unknown']}, {'target': 'node-02'},
                 {'source_retention': 0}, {'storage_retention': -1}, {'source_retention': True}, {'storage_retention': '30'}):
        file.write_text(yaml.safe_dump({**external, **edit}))
        with pytest.raises(validation.InvalidConfiguration):
            validation.backup_selection(tmp_path, 'node-01')


def test_native_backup_selection_and_required_id(tmp_path, scope):
    plan, _, _, _ = scope
    external = tmp_path / 'external'
    inventory = synthetic_installation(external, hosts={'node-01': {'ansible_host': '192.0.2.21'}})
    policy_path = inventory / 'group_vars/all.yml'
    policy = yaml.safe_load(policy_path.read_text())
    policy['sp_ops_capabilities'] = {'backup_create': True, 'docker': True, 'firewall': True}
    write(policy_path, yaml.safe_dump(policy))
    application = {**plan['application'], 'checkout': '/srv/example-app', 'target': 'node-01'}
    write(inventory.parent / 'application.yml', yaml.safe_dump(application))
    settings = {key: plan[key] for key in ('project', 'services', 'writers', 'volumes', 'broker_state')}
    write(inventory.parent / 'backup.yml', yaml.safe_dump({**settings, 'target': 'node-01'}))
    env = playbook_env(tmp_path, external, 'node-01')
    env['SP_OPS_CAPABILITIES'] = 'backup_create'
    valid = native(ROOT, env)
    assert valid.returncode == 0, valid.stdout + valid.stderr
    result = subprocess.run(['make', 'provision', 'ENV=lab', 'INSTALLATION=example-a', 'TARGET=node-01',
                             'CAPABILITIES=backup_create'], cwd=ROOT, env=env, capture_output=True, text=True)
    assert result.returncode == 2 and 'BACKUP_ID is required' in result.stdout


def test_native_store_uses_private_archive_and_reporting(tmp_path, scope):
    plan, _, _, _ = scope
    archive = make_archive(tmp_path, scope)
    directory = backup.remote_parent(plan) / plan['id']
    directory.parent.mkdir(parents=True, mode=0o700)
    for parent in (tmp_path, backup.REMOTE_ROOT, backup.REMOTE_ROOT / plan['environment'], directory.parent):
        parent.chmod(0o711)
    archive.rename(directory)
    older = '20250101t020000z'
    old_checksums = retained_fixture(directory.parent, scope, older)
    backup.publish({**plan, 'id': older, 'expected_checksums': old_checksums}, directory.parent / older)
    run = tmp_path / 'run'
    run.mkdir(mode=0o700)
    # Keep the fixture local while inheriting the guarded play connection.
    # Explicit localhost inventory must not inherit that remote connection.
    program = Path(SPEC.origin).read_text().replace("Path('/var/lib/sp-ops/backups')", f'Path({str(backup.REMOTE_ROOT)!r})')
    # Local synthetic reports use the same parent and permissions, without root
    # ownership requirements from the managed-host staging directory.
    program = program.replace('info.st_uid == 0', 'info.st_uid == os.getuid()')
    program_file = write(tmp_path / 'backup_state.py', program)
    playbook = write(tmp_path / 'store.yml', yaml.safe_dump([{
        'hosts': 'fixture', 'connection': 'sp_ops_guarded_ssh', 'gather_facts': False,
        'vars': {'sp_ops_backup': plan, 'sp_ops_backup_plan': {**plan, 'report': True},
                 'sp_ops_backup_program': "{{ lookup('ansible.builtin.file', " + repr(str(program_file)) + ") }}",
                 'sp_ops_backup_scratch': str(run),
                 'sp_ops_backup_remote_directory': str(directory)},
        'tasks': [{'ansible.builtin.include_role': {'name': 'sp_ops_backup', 'tasks_from': 'backup_store.yml'}}],
    }]))
    inventory = write(tmp_path / 'inventory.yml', yaml.safe_dump({'all': {'hosts': {
        'fixture': {'ansible_connection': 'ansible.builtin.local'}, 'localhost': None,
    }}}))
    env = {**os.environ, 'ANSIBLE_CONFIG': str(write(tmp_path / 'ansible.cfg', '')),
           'ANSIBLE_ROLES_PATH': str(ROOT / 'playbooks/roles'), 'ANSIBLE_HOME': str(tmp_path / 'ansible'),
           'ANSIBLE_CONNECTION_PLUGINS': str(ROOT / 'playbooks/connection_plugins'),
           'PYTHONPATH': str(ROOT), 'SP_OPS_RUN_DIR': str(run)}
    result = subprocess.run([str(ROOT / '.venv/bin/ansible-playbook'), '-i', str(inventory), str(playbook)],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, umask=0o077)
    assert result.returncode == 0, result.stdout + result.stderr
    assert backup.verify_artifacts(Path(plan['store']) / plan['id'], plan)
    host_records = (directory.parent / 'operations.jsonl').read_text().splitlines()
    store_records = (Path(plan['store']) / 'operations.jsonl').read_text().splitlines()
    assert [json.loads(row)['phase'] for row in host_records] == ['host_verify', 'source_retention']
    assert [json.loads(row)['phase'] for row in store_records] == ['storage_publish', 'storage_retention']
    assert not (directory.parent / older).exists()
    assert (Path(plan['store']) / older / 'state.tar.gz').is_file()
    assert 'fixture-credential' not in result.stdout + result.stderr
