"""Controller-only validation shared by Make and native Ansible."""

import ipaddress
import json
import os
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

import yaml
from ansible.plugins.action import ActionBase

CHECKOUT = Path(__file__).resolve().parents[2]
SSH_BASELINE = CHECKOUT / "playbooks/ssh-baseline-v1.conf"
SCHEMA_VERSION = 1
# Phase 1B recognizes the planned capabilities. No managed-host actions ship.
CAPABILITIES = {
    "base": False,
    "admin_access": False,
    "ssh_hardening": False,
    "firewall": False,
    "security_updates": False,
    "time_sync": False,
    "logging": False,
    "docker": False,
}
IDENTITY_KEYS = {
    "sp_ops_schema_version", "sp_ops_environment",
    "sp_ops_installation", "sp_ops_capabilities",
}
CONNECTION_KEYS = {"ansible_host", "ansible_connection", "ansible_port", "ansible_user"}
ENV_KEYS = {"SP_OPS_LOCAL", "SP_OPS_DEFAULT_ENV", "SP_OPS_DEFAULT_INSTALLATION"}
SLUG = re.compile(r"[a-z0-9][a-z0-9_-]*")
GROUP = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
SSH_DIRECTIVE = re.compile(r"([a-z]+)(?:\s*=\s*|\s+)([A-Za-z0-9_.:%!*?/@+\s-]+)", re.I)
SSH_KEYS = {"host", "hostname", "port", "user", "addressfamily"}


class InvalidConfiguration(ValueError):
    """Report an expected validation failure without dumping configuration."""


class SshRoute(NamedTuple):
    input_host: str
    destination: str
    port: int
    family: str
    user: str


class StaticYaml(yaml.SafeLoader):
    def compose_node(self, parent, index):
        event = self.peek_event()
        if getattr(event, "anchor", None):
            raise yaml.YAMLError("YAML anchors and aliases are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node)
            if not isinstance(key, str) or key in keys:
                raise yaml.YAMLError("mapping keys must be unique strings")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def require(condition, message):
    if not condition:
        raise InvalidConfiguration(message)


def read_directory(path):
    """Check selected configuration directories before walking them."""
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise InvalidConfiguration(f"Missing or inaccessible {path.name}. Check the selected configuration layout.") from exc
    require(stat.S_ISDIR(mode), f"{path.name} must be a directory without symlinks.")
    require(not mode & 0o022, f"Unsafe permissions on {path.name}. Remove group and other write access.")
    return path


def read_text(path):
    try:
        # Inspect the opened file and refuse symlinks at open time. Nonblocking
        # open also avoids waiting on a FIFO substituted for a file.
        with open(path, encoding="utf-8", opener=open_config_file) as stream:
            mode = os.fstat(stream.fileno()).st_mode
            require(stat.S_ISREG(mode), f"{path.name} must be a regular file.")
            require(not mode & 0o022, f"Unsafe permissions on {path.name}. Remove group and other write access.")
            return stream.read()
    except (OSError, UnicodeError) as exc:
        raise InvalidConfiguration(
            f"Cannot read {path.name} as UTF-8. Use a regular file without symlinks and check permissions."
        ) from exc


def open_config_file(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def dot_env(path):
    if not path.exists() and not path.is_symlink():
        return {}
    values = {}
    for number, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, raw = line.partition("=")
        key = key.strip()
        require(separator and key in ENV_KEYS and key not in values,
                f".env line {number}: use a unique supported SP_OPS setting in KEY=value form.")
        try:
            words = shlex.split(raw, comments=True, posix=True)
        except ValueError as exc:
            raise InvalidConfiguration(f".env line {number}: fix the quoting.") from exc
        require(len(words) == 1 and words[0], f".env line {number}: give one literal value and quote paths with spaces.")
        values[key] = words[0]
    return values


def external_installation(environment, installation, root_setting, checkout=CHECKOUT):
    settings = dot_env(checkout / ".env")
    environment = environment or settings.get("SP_OPS_DEFAULT_ENV", "")
    installation = installation or settings.get("SP_OPS_DEFAULT_INSTALLATION", "")
    require(SLUG.fullmatch(environment), "Select an environment using lowercase letters, digits, hyphens or underscores.")
    require(SLUG.fullmatch(installation), "Select an installation using lowercase letters, digits, hyphens or underscores.")
    config_home = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    root_value = root_setting or settings.get("SP_OPS_LOCAL") or str(Path(config_home) / "sp-ops")
    try:
        path = Path(root_value).expanduser()
    except RuntimeError as exc:
        raise InvalidConfiguration("Cannot expand SP_OPS_LOCAL. Use an absolute external configuration path.") from exc
    require(path.is_absolute(), "SP_OPS_LOCAL must point to an absolute external configuration directory.")
    try:
        root = path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise InvalidConfiguration("Cannot find the external configuration root. Set SP_OPS_LOCAL or create the default directory.") from exc
    require(not root.is_relative_to(checkout), "Move the operational configuration outside the automation checkout.")
    path = read_directory(root)
    for name in ("environments", environment, "installations", installation):
        path = read_directory(path / name)
    require(not path.is_relative_to(checkout) and not checkout.is_relative_to(path),
            "Keep the selected installation separate from the automation checkout.")
    return path, environment, installation


def read_yaml(path):
    source = read_text(path)
    try:
        data = yaml.load(source, Loader=StaticYaml)
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        raise InvalidConfiguration(
            f"Invalid static YAML in {path.parent.name}/{path.name}. Check syntax, duplicate keys and unsupported YAML features."
        ) from exc
    require(isinstance(data, dict), f"{path.name} must contain a YAML mapping.")
    return data


def normalize_ip(value):
    address = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def valid_host(value):
    if not isinstance(value, str) or not value or value.startswith("-"):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        name = value.removesuffix(".")
        return len(name) <= 253 and all(LABEL.fullmatch(label) for label in name.split("."))
    scope = getattr(address, "scope_id", None)
    return not scope or bool(re.fullmatch(r"[A-Za-z0-9_.-]+", scope))


def check_connection(values, label, *, identity=False):
    require(isinstance(values, dict), f"{label} variables must be a mapping.")
    allowed = CONNECTION_KEYS | (IDENTITY_KEYS if identity else set())
    require(not values.keys() - allowed,
            f"Unknown or unsafe variable in {label}. Use documented schema keys and direct OpenSSH settings.")
    if "ansible_connection" in values:
        require(values["ansible_connection"] in ("ssh", "ansible.builtin.ssh"),
                f"Unsafe connection in {label}. Only the OpenSSH connection is supported.")
    if "ansible_host" in values:
        require(valid_host(values["ansible_host"]), f"Invalid ansible_host in {label}. Use a hostname or IP address.")
    if "ansible_port" in values:
        port = values["ansible_port"]
        require(type(port) is int and 1 <= port <= 65535, f"Invalid ansible_port in {label}. Use an integer from 1 to 65535.")
    if "ansible_user" in values:
        user = values["ansible_user"]
        require(isinstance(user, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user),
                f"Invalid ansible_user in {label}. Use a literal SSH username.")


def inspect_group(name, group, hosts, groups):
    require(name == "all" or (GROUP.fullmatch(name) and name != "ungrouped"),
            "Invalid inventory group name. Use an Ansible group identifier and avoid reserved names.")
    groups.add(name)
    if group is None:
        return
    require(isinstance(group, dict) and not group.keys() - {"hosts", "vars", "children"},
            f"Invalid group {name}. Use standard Ansible hosts, vars and children mappings.")
    check_connection(group.get("vars", {}), f"group {name}")
    members = group.get("hosts", {})
    children = group.get("children", {})
    require(isinstance(members, dict) and isinstance(children, dict),
            f"Invalid membership in group {name}. Use host and child group mappings.")
    for alias, values in members.items():
        require(valid_host(alias), "Invalid inventory host alias. Use a hostname or IP address.")
        values = {} if values is None else values
        check_connection(values, alias)
        previous = hosts.setdefault(alias, {})
        require(all(key not in previous or previous[key] == value for key, value in values.items()),
                f"Conflicting inline settings for host {alias}. Define each host setting consistently.")
        previous.update(values)
    for child, definition in children.items():
        require(child != "all", "Reserve the inventory group all for the root.")
        inspect_group(child, definition, hosts, groups)


def validate_policy(values, environment, installation, requested):
    version = values.get("sp_ops_schema_version")
    require(type(version) is int and version == SCHEMA_VERSION,
            f"Unsupported or missing configuration schema. Set sp_ops_schema_version to {SCHEMA_VERSION} for a compatible installation.")
    require(values.get("sp_ops_environment") == environment and values.get("sp_ops_installation") == installation,
            "Installation identity mismatch. Set sp_ops_environment and sp_ops_installation to match the selected directory.")
    enabled = values.get("sp_ops_capabilities", {})
    require(isinstance(enabled, dict) and not enabled.keys() - CAPABILITIES.keys(),
            "Invalid sp_ops_capabilities. Use documented capability names.")
    require(all(type(state) is bool for state in enabled.values()), "Capability states must be YAML booleans.")
    selected = [item.strip() for item in requested.split(",")] if requested else []
    require(len(selected) == len(set(selected)) and all(item in CAPABILITIES for item in selected),
            "Unknown, blank or duplicate capability selection. Use a comma-separated list of documented names.")
    for name in selected:
        require(enabled.get(name, False), f"Capability {name} is disabled in this installation.")
        require(CAPABILITIES[name], f"Capability {name} is unavailable in this version of SP-OPS.")
    return [name for name, state in enabled.items() if state]


def snapshot_inventory(source, snapshot, environment, installation, requested):
    inventory = read_yaml(source / "hosts.yml")
    require(set(inventory) == {"all"}, "Use one static inventory with all as its root group.")
    hosts, groups = {}, set()
    inspect_group("all", inventory["all"], hosts, groups)
    require(hosts and "managed_hosts" in groups, "Define at least one host in managed_hosts.")
    aliases = {name.casefold().rstrip(".") for name in hosts}
    require(len(aliases) == len(hosts) and not aliases & {name.casefold() for name in groups | {"ungrouped"}},
            "Conflicting inventory identities. Use distinct host aliases and group names.")
    (snapshot / "hosts.yml").write_text(yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")
    enabled = None
    for folder, allowed in (("group_vars", groups), ("host_vars", hosts)):
        directory = source / folder
        if folder == "host_vars" and not directory.exists() and not directory.is_symlink():
            continue
        read_directory(directory)
        (snapshot / folder).mkdir()
        seen = set()
        try:
            files = sorted(directory.iterdir())
        except OSError as exc:
            raise InvalidConfiguration(f"Cannot list {folder}. Check directory permissions.") from exc
        for item in files:
            if item.name.startswith("."):
                continue
            require(item.suffix in (".yml", ".yaml"),
                    f"Use only flat .yml or .yaml files in {folder}. Keep other files outside this directory.")
            require(item.stem in allowed and item.stem not in seen,
                    f"Invalid or duplicate {folder} filename. Use one YAML file per known group or host.")
            seen.add(item.stem)
            values = read_yaml(item)
            identity = folder == "group_vars" and item.stem == "all"
            check_connection(values, f"{folder}/{item.stem}", identity=identity)
            if identity:
                enabled = validate_policy(values, environment, installation, requested)
            (snapshot / folder / item.name).write_text(yaml.safe_dump(values, sort_keys=False), encoding="utf-8")
    require(enabled is not None, "Missing group_vars/all.yml. Declare the schema and installation identity there.")
    return hosts, enabled


def local_command(command, message, **kwargs):
    try:
        return subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=15, check=True, **kwargs,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise InvalidConfiguration(message) from exc


def load_inventory(snapshot):
    # A separate native inventory loader uses only the validated snapshot and
    # built-in YAML and inventory-relative vars plugins.
    config = snapshot / "ansible.cfg"
    config.touch()
    env = {
        "PATH": os.defpath,
        "LC_ALL": "C.UTF-8",
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_HOME": str(snapshot / ".ansible"),
        "ANSIBLE_INVENTORY_ENABLED": "ansible.builtin.yaml",
        "ANSIBLE_VARS_ENABLED": "ansible.builtin.host_group_vars",
        "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True",
    }
    output = local_command(
        [str(Path(sys.executable).with_name("ansible-inventory")), "-i", str(snapshot / "hosts.yml"), "--list"],
        "Ansible could not load the static inventory. Check group definitions and run make setup.", cwd=snapshot, env=env,
    )
    try:
        return json.loads(output)
    except ValueError as exc:
        raise InvalidConfiguration("Ansible returned invalid inventory JSON.") from exc


def group_members(inventory, group, ancestors=frozenset()):
    require(group not in ancestors, "Inventory group membership must be acyclic.")
    members = inventory.get(group, {})
    result = set(members.get("hosts", []))
    for child in members.get("children", []):
        result.update(group_members(inventory, child, ancestors | {group}))
    return result


def select_hosts(inventory, declared, target):
    managed = group_members(inventory, "managed_hosts")
    hostvars = inventory.get("_meta", {}).get("hostvars", {})
    require(set(declared) == managed == set(hostvars), "Every inventory host must belong to managed_hosts.")
    require(target and target not in {"all", "ungrouped", "_meta"},
            "Select one named inventory host or group. Broad, empty and implicit targets are unsupported.")
    if target in managed:
        return {target: hostvars[target]}
    result = group_members(inventory, target) if target in inventory else set()
    require(result and result <= managed,
            "Target is unknown, empty or unrestricted. Use one exact managed host or group name.")
    return {host: hostvars[host] for host in sorted(result)}


def ssh_config(installation, snapshot):
    ssh_dir = installation / "ssh"
    if not ssh_dir.exists() and not ssh_dir.is_symlink():
        return "none"
    path = read_directory(ssh_dir) / "config"
    if not path.exists() and not path.is_symlink():
        return "none"
    text = read_text(path)
    for number, line in enumerate(text.splitlines(), 1):
        directive = line.partition("#")[0].strip(" \t")
        if not directive:
            continue
        match = SSH_DIRECTIVE.fullmatch(directive)
        require(match and match[1].lower() in SSH_KEYS,
                f"Unsupported SSH config directive on line {number}. Use only Host, HostName, Port, User and AddressFamily.")
    config = snapshot / "ssh-config"
    config.write_text(text, encoding="utf-8")
    return str(config)


def controller_identity():
    error = "Cannot establish controller interface addresses. Install iproute2 and run ip -j address show locally."
    try:
        data = json.loads(local_command(["ip", "-j", "address", "show"], error))
        addresses = {normalize_ip(item["local"]) for interface in data for item in interface["addr_info"]
                     if item["family"] in {"inet", "inet6"}}
    except (ValueError, KeyError, TypeError) as exc:
        if isinstance(exc, InvalidConfiguration):
            raise
        raise InvalidConfiguration(error) from exc
    require(addresses, error)
    names = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
    for name in (socket.gethostname(), socket.getfqdn()):
        name = name.casefold().rstrip(".")
        names.update((name, name.split(".", 1)[0]))
    return names, addresses


def effective_ssh_settings(hostvars, config):
    settings_by_host = {}
    endpoints = set()
    for alias, settings in sorted(hostvars.items()):
        host = settings.get("ansible_host", alias)
        command = ["ssh", "-G", "-F", config]
        if "ansible_port" in settings:
            command += ["-p", str(settings["ansible_port"])]
        if "ansible_user" in settings:
            command += ["-l", settings["ansible_user"]]
        output = local_command(command + ["--", host],
                               f"Cannot evaluate OpenSSH settings for {alias}. Check the destination and ssh/config.")
        effective = dict(line.split(" ", 1) for line in output.splitlines() if " " in line)
        destination, port = effective.get("hostname"), effective.get("port")
        require(valid_host(destination) and port and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535,
                f"Cannot establish an effective SSH host and port for {alias}.")
        family = effective.get("addressfamily")
        require(family in {"any", "inet", "inet6"}, f"Unsupported SSH address family for {alias}.")
        endpoint = (destination.casefold().rstrip("."), int(port))
        require(endpoint not in endpoints, f"Duplicate SSH destination for {alias}. Use one alias per effective host and port.")
        endpoints.add(endpoint)
        user = effective.get("user")
        require(user, f"Cannot establish an effective SSH user for {alias}.")
        settings_by_host[alias] = SshRoute(host, destination, int(port), family, user)
    return settings_by_host


def local_or_unsafe(address, controller):
    return (address in controller or address.is_loopback or address.is_unspecified
            or address.is_multicast or str(address) == "255.255.255.255")


def resolve_destinations(hosts, effective):
    names, controller = controller_identity()
    result = []
    endpoints = set()
    for alias in hosts:
        host, destination, port, family, _ = effective[alias]
        for value in (alias, host, destination):
            normalized = value.casefold().rstrip(".")
            require(normalized not in names and not normalized.endswith(".localhost"),
                    f"Control-node target rejected for {alias}. Select a remote inventory host.")
            try:
                address = normalize_ip(value)
            except ValueError:
                continue
            require(not local_or_unsafe(address, controller),
                    f"Local or unsafe SSH destination rejected for {alias}. Check the inventory IP addresses.")
        try:
            # Check every DNS answer, even when SSH is restricted to one family.
            answers = socket.getaddrinfo(destination, None, type=socket.SOCK_STREAM)
            addresses = [(record[0], normalize_ip(record[4][0]), record[4]) for record in answers]
        except (OSError, ValueError) as exc:
            raise InvalidConfiguration(
                f"Cannot resolve the effective SSH destination for {alias}. Use a resolvable name or literal address."
            ) from exc
        require(addresses, f"No IPv4 or IPv6 destination found for {alias}.")
        require(not any(local_or_unsafe(address, controller) for _, address, _ in addresses),
                f"Local or unsafe SSH destination rejected for {alias}. Check all DNS answers and SSH HostName aliases.")
        selected_family = {"inet": socket.AF_INET, "inet6": socket.AF_INET6}.get(family)
        usable = [(address, sockaddr) for af, address, sockaddr in addresses
                  if (selected_family is None or af == selected_family)
                  and (af != socket.AF_INET6 or not address.is_link_local or sockaddr[3])]
        require(usable, f"No address matches the SSH AddressFamily for {alias}.")
        endpoints_for_host = {(address, port) for address, _ in usable}
        require(not endpoints_for_host & endpoints,
                f"Duplicate SSH destination for {alias}. Use one alias per effective address and port.")
        endpoints.update(endpoints_for_host)
        # Compare normalized addresses for safety, but keep the resolver's
        # numeric spelling and scope for a later OpenSSH connection.
        numeric = {
            f"{sockaddr[0].split('%', 1)[0]}%{sockaddr[3]}"
            if len(sockaddr) == 4 and sockaddr[3] else sockaddr[0]
            for _, sockaddr in usable
        }
        result.append({"host": alias, "destination": destination, "port": port,
                       "addresses": sorted(numeric)})
    return result


def host_key_name(route):
    name = route.destination.lower().rstrip(".")
    return name if route.port == 22 else f"[{name}]:{route.port}"


def inspect_pins(known_hosts, name, alias):
    lookup = ["ssh-keygen", "-F", name, "-f", str(known_hosts)]
    missing = f"No usable pin for {alias} ({name}). Add its independently verified Ed25519 host key to ssh/known_hosts."
    matches = local_command(lookup, missing)
    entries = [line.split(maxsplit=3) for line in matches.splitlines() if line and not line.startswith("#")]
    require(entries, missing)
    for fields in entries:
        # OpenSSH finds matches and supports hashed names. Require explicit
        # host pins instead of accepting wildcard or CA trust for this policy.
        require(len(fields) >= 3 and fields[1] == "ssh-ed25519"
                and (fields[0].startswith("|1|") or fields[0].lower() == name),
                f"Unsupported pin for {alias} ({name}). Use individual, literal or hashed Ed25519 host entries.")
    output = local_command(lookup + ["-l", "-E", "sha256"], missing)
    fingerprints = [fields[2] for line in output.splitlines() if not line.startswith("#")
                    and len(fields := line.split(maxsplit=3)) >= 3 and fields[1] == "ED25519"
                    and fields[2].startswith("SHA256:")]
    require(len(fingerprints) == len(entries), missing)
    return fingerprints


def client_arguments(route, address, known_hosts):
    """Bind the baseline to one previously inspected numeric endpoint."""
    return [
        "-F", str(SSH_BASELINE),
        "-o", f'UserKnownHostsFile="{known_hosts}"',
        "-o", f"HostKeyAlias={host_key_name(route)}",
        "-o", f"AddressFamily={route.family}",
        "-p", str(route.port), "-l", route.user, "--", address,
    ]


def validate_ssh_trust(installation, snapshot, destinations, routes):
    directory = installation / "ssh"
    missing = "Missing installation ssh/known_hosts. Register independently verified host keys before SSH validation."
    require(directory.exists() or directory.is_symlink(), missing)
    read_directory(directory)
    source = directory / "known_hosts"
    require(source.exists() or source.is_symlink(), missing)
    known_hosts = snapshot / "known_hosts"
    # Keep the inspected pins and the client's trust input identical. This
    # private copy disappears before the controller-only action returns.
    known_hosts.write_text(read_text(source), encoding="utf-8")
    checks = []
    for target in destinations:
        alias = target["host"]
        route = routes[alias]
        name = host_key_name(route)
        fingerprints = inspect_pins(known_hosts, name, alias)
        for address in target["addresses"]:
            output = local_command(
                ["ssh", "-G", *client_arguments(route, address, known_hosts)],
                f"OpenSSH cannot apply SSH baseline v1 for {alias}. Use a supported client with hybrid KEX and WarnWeakCrypto.",
            )
            applied = dict(line.split(" ", 1) for line in output.splitlines() if " " in line)
            require(applied.get("stricthostkeychecking") in {"yes", "true"}
                    and applied.get("userknownhostsfile") == str(known_hosts)
                    and applied.get("globalknownhostsfile") == "none"
                    and applied.get("hostkeyalias") == name
                    and applied.get("hostname") == address
                    and applied.get("user") == route.user
                    and applied.get("port") == str(route.port)
                    and applied.get("addressfamily") == route.family,
                    f"Effective SSH settings for {alias} did not preserve the checked route and installation trust.")
        checks.append({"host": alias, "known_hosts_name": name, "fingerprints": fingerprints})
    return {"baseline": "v1", "pins": checks}


class ActionModule(ActionBase):
    """This action only invokes local inventory, resolver and inspection tools."""

    _supports_check_mode = True
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        args = self._task.args
        try:
            install, environment, installation = external_installation(
                args.get("environment", os.environ.get("SP_OPS_ENV", "")),
                args.get("installation", os.environ.get("SP_OPS_INSTALLATION", "")),
                args.get("root", os.environ.get("SP_OPS_LOCAL", "")),
            )
            requested = args.get("capabilities", os.environ.get("SP_OPS_CAPABILITIES", ""))
            target = args.get("target", os.environ.get("SP_OPS_TARGET", ""))
            ssh_mode = os.environ.get("SP_OPS_VALIDATE_SSH", "")
            require(ssh_mode in {"", "0", "1"}, "SP_OPS_VALIDATE_SSH must be 0 or 1.")
            with tempfile.TemporaryDirectory(prefix="sp-ops-inventory-") as directory:
                snapshot = Path(directory)
                declared, enabled = snapshot_inventory(
                    read_directory(install / "inventory"), snapshot,
                    environment, installation, requested,
                )
                inventory = load_inventory(snapshot)
                hosts = select_hosts(inventory, declared, target)
                config = ssh_config(install, snapshot)
                effective = effective_ssh_settings(inventory["_meta"]["hostvars"], config)
                destinations = resolve_destinations(hosts, effective)
                trust = validate_ssh_trust(install, snapshot, destinations, effective) if ssh_mode == "1" else None
            result.update(changed=False, selection={
                "environment": environment, "installation": installation, "target": target,
                "hosts": destinations, "enabled_capabilities": enabled,
            })
            if trust is not None:
                result["selection"]["ssh_trust"] = trust
        except InvalidConfiguration as exc:
            result.update(failed=True, changed=False, msg=str(exc))
        return result
