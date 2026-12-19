"""Capture and restore one quiesced Compose project's approved persistent state."""

import hashlib
import fcntl
import json
import os
import pwd
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

REMOTE_ROOT = Path('/var/lib/sp-ops/backups')
ARCHIVES = ('state.tar.gz', 'logs.tar.gz')
MANIFEST = 'manifest.json'
VOLUME_LABELS = {'com.docker.compose.project', 'com.docker.compose.volume',
                 'com.docker.compose.version', 'com.docker.compose.config-hash'}
DOCKER = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']
DOCKER_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def docker(*args):
    result = subprocess.run(DOCKER + list(args), check=False, capture_output=True, text=True,
                            env=DOCKER_ENV, timeout=120)
    require(result.returncode == 0, f'Docker {args[0]} failed; inspect the project before retrying.')
    return result.stdout.strip()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def safe_path(path):
    require(path.is_absolute() and path.resolve() == path, 'A selected path is symlinked or not canonical.')
    return path


def private_directory(path, uid):
    safe_path(path)
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o077,
            'Backup directories must be private and owned by the selected account.')


def identity(plan):
    # The target alias and address may change during recovery. Application and
    # installation identity and the approved source revision must agree.
    return {key: plan[key] for key in ('environment', 'installation', 'project', 'services', 'writers', 'volumes', 'broker_state')} | {
        'application': {key: plan['application'][key] for key in
                        ('kind', 'hub_id', 'instance', 'repository', 'checkout', 'version')},
        'backup_id': plan['id'], 'schema_version': 1,
    }


def remote_parent(plan):
    return REMOTE_ROOT / plan['environment'] / plan['installation']


def project_containers(plan):
    ids = docker('ps', '-aq', '--filter', f"label=com.docker.compose.project={plan['project']}").splitlines()
    # Select only the metadata needed; do not dump Config.Env or credentials.
    template = ('{{$rev := ""}}{{range .Config.Env}}'
                '{{if eq (index (split . "=") 0) "SP_APPLICATION_REVISION"}}'
                '{{$rev = index (split . "=") 1}}{{end}}{{end}}'
                '{"id":{{json .Id}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
                '"running":{{json .State.Running}},"exit":{{json .State.ExitCode}},'
                '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},'
                '"image":{{json .Image}},"revision":{{json $rev}},"mounts":{{json .Mounts}}}')
    containers = [json.loads(docker('inspect', '--format', template, item)) for item in ids]
    for container in containers:
        value = container['revision']
        container['revision'] = value if len(value) == 40 and all(c in '0123456789abcdef' for c in value) else None
    return containers


def valid_volume_labels(labels, project, name):
    return (isinstance(labels, dict) and labels.keys() <= VOLUME_LABELS
            and all(isinstance(value, str) for value in labels.values())
            and labels.get('com.docker.compose.project') == project
            and labels.get('com.docker.compose.volume') == name)


def selected_volumes(plan):
    return plan['volumes'].keys() | plan['broker_state'].keys()


def project_volumes(plan):
    project = plan['project']
    expected = {f'{project}_{name}': name for name in selected_volumes(plan)}
    found = set(docker('volume', 'ls', '-q', '--filter', f'label=com.docker.compose.project={project}').splitlines())
    require(expected.keys() <= found, 'A selected Compose database or broker volume is missing.')
    root = Path(docker('info', '--format', '{{.DockerRootDir}}'))
    require(root == Path('/var/lib/docker'), 'Initial backup support requires Docker’s standard local data root.')
    volumes = {}
    for full in sorted(expected):
        record = json.loads(docker('volume', 'inspect', '--format', '{{json .}}', full))
        name = expected[full]
        mount = safe_path(Path(record['Mountpoint']))
        require(record['Driver'] == 'local' and not record['Options']
                and mount == root / 'volumes' / full / '_data' and mount.is_dir()
                and valid_volume_labels(record['Labels'], project, name),
                'Only the declared project’s ordinary local named volumes are supported.')
        volumes[name] = {'path': mount, 'labels': record['Labels']}
    return volumes


def verify_consumers(plan, containers, volumes):
    approved = {c['id'] for c in containers}
    for name in volumes:
        full = f"{plan['project']}_{name}"
        consumers = set(docker('ps', '-aq', '--no-trunc', '--filter', f'volume={full}').splitlines())
        require(consumers <= approved, 'A selected volume is mounted by another Compose project.')
    mounted = {mount['Name'] for container in containers for mount in container['mounts']
               if mount['Type'] == 'volume'}
    require({f"{plan['project']}_{name}" for name in volumes} <= mounted,
            'A selected volume is not mounted by this application project.')


def writable_mounts(plan, containers):
    selected = {f"{plan['project']}_{name}" for name in selected_volumes(plan)}
    return {container['service']: {mount['Name'] for mount in container['mounts']
                                  if mount['Type'] == 'volume' and mount['RW'] and mount['Name'] in selected}
            for container in containers}


def verify_writers(plan, running):
    mounts = writable_mounts(plan, running)
    require({service for service, volumes in mounts.items() if volumes} == set(plan['writers']),
            'Declared writers differ from the running writable consumers of selected volumes.')
    require(set().union(*mounts.values()) == {f"{plan['project']}_{name}" for name in selected_volumes(plan)},
            'A selected volume has no running declared writer.')


def check_database_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        require(stream.read(16) == b'SQLite format 3\x00', 'A declared database is not SQLite.')


def check_create(plan):
    containers = project_containers(plan)
    running = [c for c in containers if c['running']]
    require(sorted(c['service'] for c in running) == sorted(plan['services']),
            'Running Compose services differ from the enabled backup declaration.')
    volumes = project_volumes(plan)
    verify_consumers(plan, containers, volumes)
    verify_writers(plan, running)
    for name, paths in plan['volumes'].items():
        for path in paths:
            check_database_file(state_file(volumes[name]['path'], path))
        for path in optional_paths(plan, name):
            state_file(volumes[name]['path'], path, optional=True)
    for name, paths in plan['broker_state'].items():
        for path in paths:
            state_file(volumes[name]['path'], path)
    if plan['include_logs']:
        for name in plan['logs']:
            require(safe_path(Path(plan['application']['checkout']) / name).is_dir(),
                    'A declared log directory is unavailable.')
    require(not (remote_parent(plan) / plan['id']).exists(), 'Backup ID already exists; choose a new ID.')
    return running, volumes


def archive_member(member):
    path = PurePosixPath(member.name)
    require(not path.is_absolute() and str(path) == member.name
            and all(part not in ('', '.', '..') for part in path.parts)
            and (member.isfile() or member.isdir())
            and not member.mode & (0o4000 if member.isdir() else 0o6000),
            'Archive contains an unsafe path, link, special file or permission.')
    return member


def state_file(root, name, *, optional=False):
    path = safe_path(root / name)
    if optional and not path.exists():
        return None
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1,
            'A selected database or broker state file is missing, linked or unsafe.')
    return path


def required_paths(plan, volume):
    return set(plan['volumes'].get(volume, [])) | set(plan['broker_state'].get(volume, []))


def optional_paths(plan, volume, *, restore=False):
    suffixes = ('-wal', '-journal', '-shm') if restore else ('-wal', '-journal')
    return {path + suffix for path in plan['volumes'].get(volume, []) for suffix in suffixes}


def write_state(archive, plan, volumes, containers):
    manifest = identity(plan) | {
        'captured_at': utc_now(),
        'images': {c['service']: c['image'] for c in containers},
        'image_revisions': {c['service']: c.get('revision') for c in containers},
        'volume_labels': {name: entry['labels'] for name, entry in volumes.items()},
    }
    metadata = archive.parent / '.manifest.json'
    metadata.write_text(json.dumps(manifest, sort_keys=True), encoding='utf-8')
    with tarfile.open(archive, 'x:gz') as bundle:
        bundle.add(metadata, arcname='manifest.json', filter=archive_member)
        for name, entry in volumes.items():
            bundle.add(entry['path'], arcname=f'volumes/{name}', recursive=False, filter=archive_member)
            for path in sorted(required_paths(plan, name) | optional_paths(plan, name)):
                source = state_file(entry['path'], path, optional=path in optional_paths(plan, name))
                if source is not None:
                    bundle.add(source, arcname=f'volumes/{name}/{path}', recursive=False, filter=archive_member)
    metadata.unlink()


def inspect_state(archive, plan, destination=None):
    with tarfile.open(archive, 'r:gz') as bundle:
        entries = bundle.getmembers()
        names = {member.name for member in entries}
        require(len(names) == len(entries), 'Archive contains duplicate entries.')
        roots = {f'volumes/{name}' for name in selected_volumes(plan)}
        required = {f'volumes/{volume}/{path}' for volume in selected_volumes(plan) for path in required_paths(plan, volume)}
        optional = {f'volumes/{volume}/{path}' for volume in selected_volumes(plan) for path in optional_paths(plan, volume)}
        for member in entries:
            archive_member(member)
            name = member.name
            require((name in {'manifest.json'} | required | optional and member.isfile())
                    or (name in roots and member.isdir()), 'Archive contains an undeclared state file.')
        require(roots | required | {'manifest.json'} <= names, 'Archive is missing declared state.')
        manifest = json.load(bundle.extractfile('manifest.json'))
        require(all(manifest.get(key) == value for key, value in identity(plan).items()),
                'Backup identity, source revision or state declaration differs from the selected installation.')
        if destination is not None:
            # The entire member list has been checked before extraction. No links,
            # special files or paths outside the fresh private stage are allowed.
            bundle.extractall(destination, filter='fully_trusted', numeric_owner=True)
    return manifest


def check_databases(stage, plan):
    for name, declared in plan['volumes'].items():
        directory = stage / 'volumes' / name
        for name in declared:
            path = state_file(directory, name)
            check_database_file(path)
            # SQLite may create shared-memory files even for read-only access
            # to a WAL database. Check a disposable copy, not the restore stage.
            with tempfile.TemporaryDirectory() as temp:
                copy = Path(temp) / path.name
                shutil.copyfile(path, copy)
                for suffix in ('-wal', '-journal'):
                    sidecar = Path(str(path) + suffix)
                    if sidecar.exists():
                        shutil.copyfile(sidecar, Path(str(copy) + suffix))
                with closing(sqlite3.connect(copy.as_uri() + '?mode=ro', uri=True)) as db:
                    require(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)],
                            'A backed-up SQLite database failed integrity_check.')


def write_logs(archive, plan, running):
    checkout = Path(plan['application']['checkout'])
    with tempfile.TemporaryDirectory(dir=archive.parent) as temp:
        root = Path(temp)
        for c in running:
            with (root / f"{c['service']}.log").open('wb') as stream:
                subprocess.run(DOCKER + ['logs', '--timestamps', c['id']], stdout=stream, stderr=subprocess.STDOUT,
                               env=DOCKER_ENV, check=True, timeout=120)
        with tarfile.open(archive, 'x:gz') as bundle:
            for path in root.iterdir():
                bundle.add(path, arcname=f'containers/{path.name}', filter=archive_member)
            for name in plan['logs']:
                path = safe_path(checkout / name)
                require(path.is_dir(), 'Declared log directory is unavailable.')
                bundle.add(path, arcname=f'bind/{name}', filter=archive_member)


def write_checksums(directory, include_logs, plan):
    names = ARCHIVES if include_logs else ARCHIVES[:1]
    metadata = inspect_state(directory / ARCHIVES[0], plan)
    metadata.update(created_at=utc_now(), archives={name: {'size_bytes': (directory / name).stat().st_size,
                                                         'sha256': digest(directory / name)} for name in names})
    (directory / MANIFEST).write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    (directory / 'SHA256SUMS').write_text(''.join(f'{digest(directory / name)}  {name}\n' for name in (*names, MANIFEST)),
                                           encoding='ascii')


def verify_artifacts(directory, plan, *, state_only=False):
    safe_path(directory)
    names = {}
    receipt = safe_path(directory / 'SHA256SUMS')
    require(receipt.is_file() and not receipt.stat().st_mode & 0o077, 'Unsafe backup checksum manifest.')
    for line in receipt.read_text(encoding='ascii').splitlines():
        checksum, separator, name = line.partition('  ')
        require(separator and name in (*ARCHIVES, MANIFEST) and name not in names and len(checksum) == 64
                and all(c in '0123456789abcdef' for c in checksum), 'Invalid backup checksum manifest.')
        path = safe_path(directory / name)
        require(path.is_file() and not path.stat().st_mode & 0o077
                and digest(path) == checksum, 'Backup checksum or private file permissions invalid.')
        names[name] = checksum
    require({ARCHIVES[0], MANIFEST} <= names.keys(), 'The state archive or JSON manifest is missing.')
    embedded = inspect_state(directory / ARCHIVES[0], plan)
    metadata = json.loads((directory / MANIFEST).read_text(encoding='utf-8'))
    require(all(metadata.get(key) == value for key, value in embedded.items()), 'Backup JSON manifest differs from the archive.')
    archives = metadata.get('archives', {})
    require(isinstance(archives, dict) and set(archives) <= set(ARCHIVES) and ARCHIVES[0] in archives
            and (state_only or set(archives) == names.keys() - {MANIFEST}), 'Backup JSON archive inventory differs.')
    for name in names.keys() - {MANIFEST}:
        require(archives.get(name) == {'sha256': names[name], 'size_bytes': (directory / name).stat().st_size},
                'Backup JSON archive size or checksum differs.')
    return names


def ensure_remote_parent(plan):
    parent = remote_parent(plan)
    for directory in (REMOTE_ROOT.parent, REMOTE_ROOT, REMOTE_ROOT / plan['environment'], parent):
        try:
            directory.mkdir(mode=0o711)
            # The private umask must not prevent the inspected SSH user from
            # traversing root-owned parents to its own mode-0700 backup.
            directory.chmod(0o711)
        except FileExistsError:
            pass
        safe_path(directory)
        info = directory.stat()
        require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
                and (pwd.getpwnam(plan['owner']).pw_uid == 0 or info.st_mode & 0o001),
                'Unsafe remote backup directory.')
    return parent


@contextmanager
def backup_lock(plan):
    parent = ensure_remote_parent(plan)
    with os.fdopen(os.open(parent / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def create(plan):
    running, volumes = check_create(plan)
    parent = remote_parent(plan)
    uid = pwd.getpwnam(plan['owner']).pw_uid
    with tempfile.TemporaryDirectory(prefix='.backup-', dir=parent) as temp:
        stage = Path(temp) / plan['id']
        stage.mkdir(mode=0o700)
        ids = [c['id'] for c in running if c['service'] in plan['writers']]
        original_ids = {c['id'] for c in running}
        unaffected_ids = original_ids - set(ids)
        try:
            docker('stop', '--timeout', '60', *ids)
            stopped = project_containers(plan)
            require({c['id'] for c in stopped if c['id'] in ids and not c['running'] and c['exit'] in (0, 130, 143)} == set(ids),
                    'Writers did not stop cleanly.')
            active = [c for c in stopped if c['running']]
            require({c['id'] for c in active} == unaffected_ids and not any(writable_mounts(plan, active).values()),
                    'A non-writer stopped or a selected volume still has an active writer.')
            verify_consumers(plan, stopped, volumes)
            require(project_volumes(plan) == volumes, 'Volume state changed while stopping writers.')
            write_state(stage / ARCHIVES[0], plan, volumes, running)
            if plan['include_logs']:
                write_logs(stage / ARCHIVES[1], plan, running)
        finally:
            # Resume the same containers, even when backup creation fails.
            docker('start', *ids)
            deadline = time.monotonic() + 60
            while True:
                resumed = [c for c in project_containers(plan) if c['running']]
                if {c['id'] for c in resumed} == original_ids and all(c.get('health') in (None, 'healthy') for c in resumed):
                    break
                require(time.monotonic() < deadline,
                        'Original services did not resume healthy; use the application recovery procedure.')
                time.sleep(2)
        with tempfile.TemporaryDirectory(dir=stage) as verification:
            location = Path(verification)
            inspect_state(stage / ARCHIVES[0], plan, location)
            check_databases(location, plan)
        write_checksums(stage, plan['include_logs'], plan)
        final = parent / plan['id']
        for path in stage.iterdir():
            os.chmod(path, 0o600)
            os.chown(path, uid, -1)
        require(not final.exists(), 'Backup ID already exists; choose a new ID.')
        os.chown(stage, uid, -1)
        stage.rename(final)
    return 'Backup created, SQLite integrity verified, and original services resumed.'


def publish(plan, source):
    uid = os.getuid()
    store = Path(plan['store'])
    safe_path(store)
    store.mkdir(mode=0o700, exist_ok=True)
    private_directory(store, uid)
    checksums = verify_artifacts(source, plan)
    require(checksums == plan['expected_checksums'], 'Transferred checksums differ from the inspected source.')
    final = store / plan['id']
    if final.exists():
        private_directory(final, uid)
        require(verify_artifacts(final, plan) == checksums, 'A different backup already uses this ID.')
        return 'Identical backup already stored.'
    with tempfile.TemporaryDirectory(prefix='.backup-', dir=store) as tmp:
        stage = Path(tmp) / plan['id']
        stage.mkdir(mode=0o700)
        for name in ('SHA256SUMS', *checksums):
            shutil.copyfile(source / name, stage / name)
            (stage / name).chmod(0o600)
        require(verify_artifacts(stage, plan) == checksums, 'Stored backup verification failed.')
        stage.rename(final)
    return 'Backup stored and SHA-256 verified.'


@contextmanager
def storage_lock(plan):
    store = safe_path(Path(plan['store']))
    store.mkdir(mode=0o700, exist_ok=True)
    private_directory(store, os.getuid())
    with os.fdopen(os.open(store / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+') as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
                'Unsafe controller backup lock.')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield store


def verified_set(directory, plan, uid):
    """Verify a historical backup using its own declaration and selected identity."""
    private_directory(directory, uid)
    manifest = safe_path(directory / MANIFEST)
    require(manifest.is_file() and manifest.stat().st_uid == uid and not manifest.stat().st_mode & 0o077,
            'Unsafe retention manifest.')
    metadata = json.loads(manifest.read_text(encoding='utf-8'))
    require(metadata['schema_version'] == 1 and metadata['backup_id'] == directory.name
            and all(metadata[key] == plan[key] for key in ('environment', 'installation', 'project'))
            and all(metadata['application'][key] == plan['application'][key]
                    for key in ('kind', 'hub_id', 'instance', 'repository')),
            'Backup does not belong to this installation and application.')
    historical = {**plan, **{key: metadata[key] for key in
                            ('services', 'writers', 'volumes', 'broker_state', 'application')}, 'id': directory.name}
    checksums = verify_artifacts(directory, historical)
    files = {'SHA256SUMS', *checksums}
    require({path.name for path in directory.iterdir()} == files, 'Backup set has extra or missing files.')
    for name in files:
        info = (directory / name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1,
                'Backup set contains an unsafe file.')
    timestamp = datetime.fromisoformat(metadata['captured_at'])
    require(timestamp.tzinfo is not None and timestamp.utcoffset() == timezone.utc.utcoffset(timestamp),
            'Backup capture timestamp is not UTC.')
    return timestamp, checksums


def retain_backups(root, plan, uid, limit, destination=None):
    # The current transfer must be present and fully verified before any
    # deletion. A source may be removed only if its exact copy is retained at
    # the destination, not merely because the same backup ID exists there.
    current = root / plan['id']
    verified_current = verified_set(current, plan, uid)
    _, checksums = verified_current
    require(checksums == plan['expected_checksums'], 'Stored backup changed before retention.')
    if destination is not None:
        require(destination.get(plan['id']) == checksums, 'The transferred backup is not verified at the destination.')
    verified = {current.name: verified_current}
    skipped = 0
    for directory in root.iterdir():
        if directory == current or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', directory.name):
            continue
        if not directory.is_dir() and not directory.is_symlink():
            continue
        try:
            verified[directory.name] = verified_set(directory, plan, uid)
        except (ValueError, OSError, TypeError, KeyError, AttributeError, tarfile.TarError):
            skipped += 1
    newest = sorted((name for name in verified if name != plan['id']),
                    key=lambda name: (verified[name][0], name), reverse=True)
    kept = {plan['id'], *newest[:limit - 1]}
    eligible = []
    for name in newest[limit - 1:]:
        if destination is not None and destination.get(name) != verified[name][1]:
            # Keep source-only backups and any mismatched remote copy intact.
            kept.add(name)
            continue
        directory = root / name
        try:
            unchanged = verified_set(directory, plan, uid) == verified[name]
        except (ValueError, OSError, TypeError, KeyError, AttributeError, tarfile.TarError):
            unchanged = False
        if not unchanged:
            skipped += 1
            continue
        retired = root / f'.retired-{name}'
        require(not retired.exists() and not retired.is_symlink(), 'A previous retention cleanup needs review.')
        eligible.append(name)
    removed = []
    for name in eligible:
        directory = root / name
        retired = root / f'.retired-{name}'
        directory.rename(retired)
        # Delete only the individually verified files, never a recursive tree.
        for item in ('SHA256SUMS', *verified[name][1]):
            (retired / item).unlink()
        retired.rmdir()
        removed.append(name)
    return {'retained': {name: verified[name][1] for name in sorted(kept)},
            'pruned': removed, 'skipped': skipped}


def restore_destinations(plan):
    containers = project_containers(plan)
    require(not any(c['running'] for c in containers), 'Stop the application before restore.')
    require(set(plan['services']) <= {c['service'] for c in containers},
            'Restore requires an already deployed Compose project.')
    volumes = project_volumes(plan)
    verify_consumers(plan, containers, volumes)
    for name, entry in volumes.items():
        for path in required_paths(plan, name) | optional_paths(plan, name, restore=True):
            destination = safe_path(entry['path'] / path)
            require(destination.parent.is_dir(), 'A selected restore destination directory is missing.')
            state_file(entry['path'], path, optional=True)
    return volumes


def same_file(source, destination):
    a, b = source.stat(), destination.stat()
    return (a.st_uid == b.st_uid and a.st_gid == b.st_gid
            and stat.S_IMODE(a.st_mode) == stat.S_IMODE(b.st_mode) and digest(source) == digest(destination))


def replace_state(stage, plan, volumes):
    workspaces = []
    replacements = []
    applied = []
    cleanup = True
    try:
        # Prepare every replacement on its destination filesystem before
        # altering any live data. Existing files are retained until success.
        for name, entry in volumes.items():
            root = entry['path']
            workspace = Path(tempfile.mkdtemp(prefix='.sp-ops-restore-', dir=root))
            workspaces.append(workspace)
            for index, path in enumerate(sorted(required_paths(plan, name) | optional_paths(plan, name, restore=True))):
                destination = safe_path(root / path)
                original = state_file(root, path, optional=True)
                source = stage / 'volumes' / name / path
                staged = None
                if source.exists():
                    staged = workspace / f'new-{index}'
                    subprocess.run(['/usr/bin/cp', '-a', str(source), str(staged)], check=True)
                    require(same_file(source, staged), 'Staged restore data failed integrity verification.')
                replacements.append((destination, original, staged, source, workspace / f'old-{index}'))
        for destination, original, staged, _, old in replacements:
            applied.append((destination, original, old))
            if original is not None:
                original.rename(old)
            if staged is not None:
                staged.rename(destination)
        for destination, _, staged, source, _ in replacements:
            # The rename was on the same filesystem; verify restored contents
            # against the archive stage and absence of obsolete SQLite sidecars.
            if staged is None:
                require(not destination.exists(), 'An obsolete selected SQLite sidecar remains.')
            else:
                require(same_file(source, destination), 'Restored state differs from the verified archive.')
    except (OSError, ValueError, subprocess.SubprocessError):
        try:
            for destination, original, old in reversed(applied):
                if old.exists():
                    old.replace(destination)
                elif original is None and destination.exists():
                    destination.unlink()
        except OSError:
            cleanup = False
            raise ValueError('Restore rollback failed. Retain private recovery files and keep services stopped.') from None
        raise
    finally:
        if cleanup:
            for workspace in workspaces:
                shutil.rmtree(workspace)


def restore(plan, source, check=False):
    checksums = verify_artifacts(source, plan, state_only=True)
    volumes = restore_destinations(plan)
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp)
        manifest = inspect_state(source / ARCHIVES[0], plan, stage)
        check_databases(stage, plan)
        require(digest(source / ARCHIVES[0]) == checksums[ARCHIVES[0]], 'Backup changed during verification.')
        labels = manifest['volume_labels']
        require(set(labels) == selected_volumes(plan), 'Backup volume metadata is incomplete.')
        for name, entry in labels.items():
            require(valid_volume_labels(entry, plan['project'], name),
                    'Backup volume labels do not identify the selected Compose project.')
            require(volumes[name]['labels'] == entry, 'Destination Compose volume metadata differs from the backup.')
        if check:
            return 'Restore prerequisites verified; no destination changes.'
        replace_state(stage, plan, volumes)
    return 'Selected database and broker state restored. Services remain stopped pending explicit startup approval.'


def run_operation(plan, operation):
    if operation == 'check-create':
        check_create(plan)
        result = 'Backup prerequisites verified; no services stopped.'
    elif operation == 'create':
        check_create(plan)
        with backup_lock(plan):
            result = create(plan)
    elif operation == 'remote-store':
        directory = remote_parent(plan) / plan['id']
        private_directory(directory, pwd.getpwnam(plan['owner']).pw_uid)
        result = verify_artifacts(directory, plan)
    elif operation == 'publish':
        with storage_lock(plan):
            result = publish(plan, Path(sys.argv[2]))
    elif operation == 'storage-retention':
        with storage_lock(plan) as store:
            result = retain_backups(store, plan, os.getuid(), plan['storage_retention'])
    elif operation == 'source-retention':
        with backup_lock(plan):
            result = retain_backups(remote_parent(plan), plan, pwd.getpwnam(plan['owner']).pw_uid,
                                    plan['source_retention'], destination=plan['retained_destination'])
    elif operation == 'local-restore':
        directory = Path(plan['store']) / plan['id']
        private_directory(directory.parent, os.getuid())
        private_directory(directory, os.getuid())
        result = verify_artifacts(directory, plan)
    elif operation in ('restore', 'check-restore'):
        source = Path(sys.argv[2])
        if operation == 'check-restore':
            result = restore(plan, source, check=True)
        else:
            verify_artifacts(source, plan, state_only=True)
            restore_destinations(plan)
            with backup_lock(plan):
                result = restore(plan, source)
    elif operation in ('report-store-failure', 'report-restore-result'):
        result = 'Operation outcome recorded.'
    else:
        raise ValueError('Unknown backup operation.')
    return result


REPORT_PHASES = {
    'create': ('backup_create', 'host_create', False),
    'remote-store': ('backup_store', 'host_verify', False),
    'publish': ('backup_store', 'storage_publish', True),
    'storage-retention': ('backup_store', 'storage_retention', True),
    'source-retention': ('backup_store', 'source_retention', False),
    'local-restore': ('backup_restore', 'storage_verify', True),
    'restore': ('backup_restore', 'host_restore', False),
    'report-store-failure': ('backup_store', 'storage_transfer', True),
    'report-restore-result': ('backup_restore', 'storage_restore_result', True),
}


def report(plan, operation, started, error=None):
    if operation not in REPORT_PHASES or not plan.get('report', True):
        return
    name, phase, local = REPORT_PHASES[operation]
    if local:
        root = safe_path(Path(plan['store']))
        root.mkdir(mode=0o700, exist_ok=True)
        private_directory(root, os.getuid())
    else:
        root = ensure_remote_parent(plan)
    archive_paths = root / plan['id']
    if operation == 'restore':
        archive_paths = Path(sys.argv[2])
    size = sum(path.stat().st_size for item in ARCHIVES
               if (path := archive_paths / item).is_file() and not path.is_symlink())
    status = 'failure' if error else 'success'
    failure = error
    if operation in ('report-store-failure', 'report-restore-result'):
        status = plan['outcome']['status']
        failure = plan['outcome'].get('failure')
    duration = time.monotonic() - started
    if local and operation in ('publish', 'report-store-failure', 'report-restore-result') and plan.get('report_started_at'):
        duration = (datetime.now(timezone.utc) - datetime.fromisoformat(plan['report_started_at'])).total_seconds()
    entry = {'schema_version': 1, 'operation': name, 'phase': phase,
             'environment': plan['environment'], 'installation': plan['installation'],
             'instance': plan['application']['instance'], 'backup_id': plan['id'],
             'timestamp': utc_now(), 'status': status,
             'duration_seconds': round(max(duration, 0), 3), 'archive_size_bytes': size or None,
             'integrity_verified': status == 'success', 'failure': failure}
    path = root / 'operations.jsonl'
    with os.fdopen(os.open(path, os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'a') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                'Unsafe backup operation report file.')
        stream.write(json.dumps(entry, sort_keys=True) + '\n')


def failure_message(exc):
    return str(exc) if type(exc) is ValueError else f'Backup operation failed ({type(exc).__name__}).'


def main():
    os.umask(0o077)
    plan = json.load(sys.stdin)
    operation = sys.argv[1]
    started = time.monotonic()
    try:
        result = run_operation(plan, operation)
    except (ValueError, OSError, sqlite3.Error, tarfile.TarError, subprocess.SubprocessError, KeyError) as exc:
        report(plan, operation, started, failure_message(exc))
        raise
    report(plan, operation, started)
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, sqlite3.Error, tarfile.TarError, subprocess.SubprocessError, KeyError) as exc:
        # Never print raw command output, database rows, or archive contents.
        print(failure_message(exc), file=sys.stderr)
        sys.exit(1)
