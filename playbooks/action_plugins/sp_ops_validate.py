"""Validate on the controller and optionally inspect one prepared SSH host."""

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
import uuid
from pathlib import Path
from typing import NamedTuple

import yaml
from ansible import context
from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.playbook.play_context import PlayContext
from ansible.plugins.action import ActionBase
from ansible.plugins.loader import become_loader

CHECKOUT = Path(__file__).resolve().parents[2]
SSH_BASELINE = CHECKOUT / "playbooks/ssh-baseline-v1.conf"
SCHEMA_VERSION = 1
# Recognize planned capabilities and expose only those implemented.
CAPABILITIES = {
    "base": True,
    "admin_access": False,
    "ssh_hardening": False,
    "firewall": True,
    "security_updates": True,
    "time_sync": True,
    "logging": True,
    "docker": True,
    "dns_caching": True,
}
IDENTITY_KEYS = {
    "sp_ops_schema_version", "sp_ops_environment",
    "sp_ops_installation", "sp_ops_capabilities", "sp_ops_ntp_policy",
    "sp_ops_ntp_servers", "sp_ops_ntp_pools",
    "sp_ops_dns_stale_retention_seconds", "sp_ops_journal_max_use_mb",
    "sp_ops_docker_log_max_size_mb", "sp_ops_docker_log_max_files",
    "sp_ops_firewall_allow_ssh_from_anywhere",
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
    if "dns_caching" in selected:
        retention = values.get("sp_ops_dns_stale_retention_seconds", 0)
        require(type(retention) is int and 0 <= retention <= 3600,
                "sp_ops_dns_stale_retention_seconds must be an integer from 0 through 3600.")
    if "logging" in selected:
        journal_limit = values.get("sp_ops_journal_max_use_mb", 256)
        require(type(journal_limit) is int and 1 <= journal_limit <= 2**43 - 1,
                "sp_ops_journal_max_use_mb must be a positive integer in MiB within systemd's byte range.")
    if "docker" in selected:
        require(enabled.get("firewall", False),
                "Enable and independently apply the firewall capability before Docker.")
    if {"firewall", "docker"} & set(selected):
        require(values.get("sp_ops_firewall_allow_ssh_from_anywhere") is True,
                "Explicitly approve all-source SSH ingress with sp_ops_firewall_allow_ssh_from_anywhere: true; "
                "otherwise do not select firewall or Docker.")
    if "docker" in selected:
        for key, default in (("sp_ops_docker_log_max_size_mb", 20),
                             ("sp_ops_docker_log_max_files", 5)):
            limit = values.get(key, default)
            require(type(limit) is int and 1 <= limit <= 2**31 - 1,
                    f"{key} must be a positive integer.")
    ntp_policy = values.get("sp_ops_ntp_policy", "preserve")
    require(ntp_policy in ("preserve", "provider", "explicit"),
            "sp_ops_ntp_policy must be preserve, provider or explicit.")
    if {"sp_ops_ntp_servers", "sp_ops_ntp_pools"} & values.keys() or (
        ntp_policy == "explicit" and "time_sync" in selected
    ):
        servers = values.get("sp_ops_ntp_servers", [])
        pools = values.get("sp_ops_ntp_pools", [])
        require(isinstance(servers, list) and isinstance(pools, list), "Use YAML lists for NTP servers and pools.")
        sources = servers + pools
        require(1 <= len(sources) <= 8
                and all(valid_host(server) and "%" not in server for server in sources),
                "Declare one to eight literal NTP sources in sp_ops_ntp_servers or sp_ops_ntp_pools.")
        normalized = [server.casefold().rstrip(".") for server in sources]
        require(len(set(normalized)) == len(normalized), "Declare each NTP server only once.")
        for server in normalized:
            require(server != "localhost" and not server.endswith(".localhost"),
                    "NTP servers must identify external time sources, not localhost.")
            try:
                address = normalize_ip(server)
            except ValueError:
                continue
            require(not local_or_unsafe(address, set()), "Unsafe NTP server address.")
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


def client_arguments(route, address, known_hosts, baseline=None):
    """Bind the baseline to one previously inspected numeric endpoint."""
    family = route.family
    if family == "any":
        family = "inet6" if ipaddress.ip_address(address).version == 6 else "inet"
    return [
        "-F", str(baseline or SSH_BASELINE),
        "-o", f'UserKnownHostsFile="{known_hosts}"',
        "-o", f"HostKeyAlias={host_key_name(route)}",
        "-o", f"AddressFamily={family}",
        "-p", str(route.port), "-l", route.user, "--", address,
    ]


def validate_ssh_trust(installation, snapshot, destinations, routes, baseline=None):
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
            arguments = client_arguments(route, address, known_hosts, baseline)
            output = local_command(
                ["/usr/bin/ssh", "-G", *arguments],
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
                    and f"AddressFamily={applied.get('addressfamily')}" in arguments,
                    f"Effective SSH settings for {alias} did not preserve the checked route and installation trust.")
        checks.append({"host": alias, "known_hosts_name": name, "fingerprints": fingerprints})
    return {"baseline": "v1", "pins": checks}


def ssh_evidence(trace, fingerprints):
    """Extract native negotiation records without relaying the raw debug trace."""
    trace = trace.replace("\r\n", "\n")
    host_key = re.search(r"^debug1: Server host key: ssh-ed25519 (SHA256:[A-Za-z0-9+/]+)$", trace, re.M)
    auth = re.search(r'^Authenticated to .* using "publickey"\.$', trace, re.M)
    require(host_key and host_key[1] in fingerprints and auth and host_key.end() < auth.start(),
            "OpenSSH did not provide complete pinned peer and public-key authentication evidence.")
    handshake = trace[:host_key.start()]
    peer = re.search(r"^debug1: Remote protocol version 2\.0, remote software version (OpenSSH_[A-Za-z0-9.]+)", handshake, re.M)
    kex = re.search(r"^debug1: kex: algorithm: ([\w@.-]+)$", handshake, re.M)
    ciphers = re.findall(r"^debug1: kex: (server->client|client->server) cipher: ([\w@.-]+) MAC: ([\w@.<>-]+) ", handshake, re.M)
    require(peer and kex and len(ciphers) == 2
            and {direction for direction, _, _ in ciphers} == {"server->client", "client->server"},
            "OpenSSH did not provide complete negotiated policy evidence.")
    require(not any(line.startswith(("** WARNING:", "Warning:")) for line in trace.splitlines()),
            "OpenSSH reported a warning. Stop and investigate the installed versions and trust configuration.")
    return {
        "peer_openssh": peer[1], "peer_fingerprint": host_key[1], "authentication": "publickey",
        "key_exchange": kex[1], "host_key_algorithm": "ssh-ed25519",
        "transport": {direction: {"cipher": cipher, "mac": mac} for direction, cipher, mac in ciphers},
    }


def probe_findings(output):
    fields = {
        "os", "version", "architecture", "python", "administration", "cpu", "memory_kib",
        "root_available_kib", "default_route", "default_route_v6", "dns", "resolver_config", "utc", "clock_synchronized",
        "openssh-server", "docker.io", "docker-ce", "podman", "ufw", "firewalld",
        "docker-active", "podman-active", "ufw-active", "firewalld-active", "complete",
    }
    findings = {}
    for line in output.splitlines():
        name, _, value = line.partition("=")
        if name in fields and re.fullmatch(r"[a-zA-Z0-9.():+_ ~-]{0,100}", value):
            require(name not in findings, "The host returned duplicate preflight fields.")
            findings[name] = value or "unavailable"
    require(findings.pop("complete", None) == "yes", "The host did not complete the read-only inspection.")
    errors = []
    if not (findings.get("os") == "ubuntu" and findings.get("architecture") == "x86_64"
            and re.match(r"^26\.04\.1(?: |$)", findings.get("version", ""))):
        errors.append("Expected Ubuntu 26.04.1 LTS amd64. Select a prepared host on the qualified platform.")
    python = re.fullmatch(r"3\.(\d{1,2})\.\d+", findings.get("python", ""))
    if not python or not 9 <= int(python[1]) <= 15:
        errors.append("Ansible Core 2.22 requires target Python 3.9 through 3.15. Prepare /usr/bin/python3 separately.")
    warnings = []
    if findings.get("clock_synchronized") != "yes":
        warnings.append("Clock synchronization was not confirmed.")
    if findings.get("dns") != "localhost-resolved":
        warnings.append("Local name service resolution was not confirmed.")
    if findings.get("resolver_config") != "present":
        warnings.append("No nameserver entry was found in the default resolver configuration.")
    if "present" not in (findings.get("default_route"), findings.get("default_route_v6")):
        warnings.append("No default route was found in the default IPv4 or IPv6 routing table.")
    for name in ("docker.io", "docker-ce", "podman", "ufw", "firewalld"):
        if findings.get(name, "unavailable") != "unavailable" or findings.get(f"{name}-active") == "active":
            warnings.append(f"Review existing {name} installation or service before later changes.")
    return findings, errors, warnings


def guarded_ssh_options(route, address, snapshot, *, trace=False):
    # Explicit SSH options precede the connection plugin's defaults. The
    # plugin receives only vetted options and never reads the original inventory.
    args = client_arguments(route, address, snapshot / "known_hosts", snapshot / "baseline")
    return {
        "host": address, "ssh_executable": "/usr/bin/ssh",
        "ssh_args": shlex.join([
            *(["-v"] if trace else []), "-T", "-a", "-x", "-o", "ClearAllForwardings=yes",
            "-o", "PreferredAuthentications=publickey", "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=2", *args[:-2],
        ]),
        "ssh_common_args": "", "ssh_extra_args": "", "host_key_checking": True,
        "password_mechanism": "disable", "reconnection_retries": 0, "timeout": 10, "use_tty": False,
    }


def revalidate_route(host, route, destination):
    require(resolve_destinations([host], {host: route}) == [destination],
            "The destination changed after inspection. Verify DNS and local routes before retrying.")


def guarded_ssh_command(loader, snapshot, host, route, destination, command, *, become_password=None):
    address, = destination["addresses"]
    play_context = PlayContext()
    play_context.no_log = become_password is not None
    connection = loader.get("ansible.builtin.ssh", play_context)
    require(connection is not None, "Ansible's built-in SSH connection plugin is unavailable. Run make setup.")
    connection.set_options(direct=guarded_ssh_options(route, address, snapshot, trace=True))
    try:
        if become_password is not None:
            sudo = become_loader.get("ansible.builtin.sudo")
            require(sudo is not None, "Ansible's built-in sudo plugin is unavailable. Run make setup.")
            sudo.set_options(direct={
                "become_exe": "/usr/bin/sudo", "become_user": "root",
                "become_flags": "-H -S -n -k", "become_pass": become_password,
            })
            connection.set_become_plugin(sudo)
            command = sudo.build_become_command(command, connection._shell)
        revalidate_route(host, route, destination)
        return connection.exec_command(command, sudoable=become_password is not None)
    except AnsibleConnectionFailure as exc:
        if become_password is not None:
            raise InvalidConfiguration("The guarded SSH connection for the sudo check failed. Check trust and reachability.") from None
        trace = str(exc)
        if "Host key verification failed" in trace or "HOST IDENTIFICATION HAS CHANGED" in trace:
            message = "SSH host key verification failed. Confirm the presented identity independently before changing any pin."
        elif "Permission denied" in trace or "Too many authentication failures" in trace:
            message = "SSH administrator authentication failed. Confirm the selected user and existing Ed25519 key or agent."
        elif "no matching" in trace:
            message = "SSH could not negotiate baseline v1. Check the prepared server's native SSH policy and version."
        else:
            message = "SSH connection failed. Check reachability, the selected port and the prepared server."
        raise InvalidConfiguration(message) from exc
    finally:
        connection.close()


def run_preflight(loader, snapshot, host, route, destination, pins, *, become_password=""):
    require(len(destination["addresses"]) == 1,
            "Preflight needs one inspected address. Select a literal address or narrow AddressFamily.")
    try:
        version = subprocess.run(["/usr/bin/ssh", "-V"], capture_output=True, text=True, timeout=5, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise InvalidConfiguration("Cannot inspect the local OpenSSH client.") from exc
    client_version = re.search(r"OpenSSH_[\w.]+", version.stderr + version.stdout)
    require(client_version, "Cannot identify the local OpenSSH client version.")
    script = (CHECKOUT / "playbooks/preflight-probe.sh").read_text(encoding="utf-8")
    status, output, error = guarded_ssh_command(
        loader, snapshot, host, route, destination, "/usr/bin/timeout 35 /bin/sh -c " + shlex.quote(script),
    )
    require(status == 0, "SSH connected but the read-only inspection failed or timed out. Check the remote shell and system tools.")
    evidence = ssh_evidence(error.decode(errors="replace"), pins)
    findings, errors, warnings = probe_findings(output.decode(errors="replace"))
    if findings.get("administration") != "root":
        try:
            status, output, error = guarded_ssh_command(
                loader, snapshot, host, route, destination, "/usr/bin/id -u", become_password=become_password,
            )
        except AnsibleError:
            status = 1
        if status == 0 and output.strip() == b"0":
            sudo_evidence = ssh_evidence(error.decode(errors="replace"), [evidence["peer_fingerprint"]])
            findings["administration"] = "root"
            evidence["sudo_transport"] = sudo_evidence
        elif become_password:
            errors.append("Sudo did not verify root access. Check the password and the account's sudo permissions.")
        else:
            errors.append("Passwordless sudo did not verify root access. If sudo requires a password, use make preflight-interactive.")
    return {"controller_openssh": client_version[0], "ssh": evidence, "host": findings,
            "warnings": warnings, "prerequisite_errors": errors}


def provision_snapshot():
    directory = os.environ.get("SP_OPS_RUN_DIR")
    require(
        os.environ.get("SP_OPS_OPERATION") in {"provision", "qualify_dns"}
        and directory,
        "Provisioning requires the SP-OPS launcher. Use make provision or "
        "make qualify-dns.",
    )
    return read_directory(Path(directory)) / "provision"


class ActionModule(ActionBase):
    """Guard the transport before any preflight command can run."""

    _supports_check_mode = True
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        args = self._task.args
        try:
            provision = args.get("provision", False)
            dns_qualification = args.get("dns_qualification", False)
            require(type(dns_qualification) is bool,
                    "dns_qualification must be a YAML boolean.")
            require(not dns_qualification or provision,
                    "DNS qualification requires the guarded provisioning path.")
            require(not dns_qualification or not self._task.check_mode,
                    "DNS qualification does not support check mode.")
            environment = args.get("environment", os.environ.get("SP_OPS_ENV", ""))
            installation = args.get("installation", os.environ.get("SP_OPS_INSTALLATION", ""))
            requested = args.get("capabilities", os.environ.get("SP_OPS_CAPABILITIES", ""))
            target = args.get("target", os.environ.get("SP_OPS_TARGET", ""))
            if provision:
                require(environment and installation and target and requested,
                        "Provisioning requires explicit ENV, INSTALLATION, TARGET and CAPABILITIES.")
                time_action = os.environ.get("SP_OPS_TIME_ACTION", "")
                require(not time_action or (requested.strip() == "time_sync"
                                            and time_action in {"stage", "activate", "verify"}),
                        "TIME_ACTION accepts stage, activate or verify with CAPABILITIES=time_sync.")
                approved_snapshot = provision_snapshot()
            install, environment, installation = external_installation(
                environment, installation,
                args.get("root", os.environ.get("SP_OPS_LOCAL", "")),
            )
            ssh_mode = os.environ.get("SP_OPS_VALIDATE_SSH", "")
            require(ssh_mode in {"", "0", "1"}, "SP_OPS_VALIDATE_SSH must be 0 or 1.")
            preflight = os.environ.get("SP_OPS_PREFLIGHT", "")
            require(preflight in {"", "0", "1"}, "SP_OPS_PREFLIGHT must be 0 or 1.")
            require(provision or preflight != "1" or (not self._task.check_mode and not requested),
                    "Preflight requires an explicit normal run and no capability selection.")
            report = None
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
                trust = None
                if provision or preflight == "1":
                    require(list(hosts) == [target], "Preflight and provisioning require the exact alias of one inventory host.")
                    if provision:
                        capability = requested.strip()
                        require(capability in CAPABILITIES and CAPABILITIES[capability],
                                "Select one available capability.")
                        if dns_qualification:
                            require(capability == "dns_caching",
                                    "DNS qualification requires CAPABILITIES=dns_caching.")
                            require(
                                hosts[target].get(
                                    "sp_ops_dns_stale_retention_seconds", 0
                                ) == 0,
                                "DNS qualification requires persistent stale retention to be zero.",
                            )
                        if capability == "time_sync":
                            ntp_policy = hosts[target].get("sp_ops_ntp_policy", "preserve")
                            time_action = time_action or ("stage" if ntp_policy == "explicit" else "verify")
                            require(time_action == "verify" or ntp_policy == "explicit",
                                    "Only explicit NTP policy supports stage or activate. Use TIME_ACTION=verify.")
                    baseline = snapshot / "baseline"
                    baseline.write_bytes(SSH_BASELINE.read_bytes())
                    trust = validate_ssh_trust(install, snapshot, destinations, effective, baseline)
                    pins = trust["pins"][0]["fingerprints"]
                    if provision:
                        require(len(set(pins)) == 1, "Provisioning requires one independently verified peer key.")
                    # The CLI owns the prompt. Never source a password from
                    # the external inventory, an environment variable or a file.
                    become_password = ""
                    if context.CLIARGS.get("become_ask_pass"):
                        become_password = self._play_context.become_pass or ""
                    report = run_preflight(self._shared_loader_obj.connection_loader, snapshot, target,
                                           effective[target], destinations[0], pins, become_password=become_password)
                    if provision and not report["prerequisite_errors"]:
                        approved_snapshot.mkdir(mode=0o700)
                        for item in ("baseline", "known_hosts"):
                            (approved_snapshot / item).write_bytes((snapshot / item).read_bytes())
                        (approved_snapshot / "route.json").write_text(json.dumps({
                            "host": target, "route": effective[target], "destination": destinations[0],
                        }), encoding="utf-8")
                elif ssh_mode == "1":
                    trust = validate_ssh_trust(install, snapshot, destinations, effective)
            result.update(changed=False, selection={
                "environment": environment, "installation": installation, "target": target,
                "hosts": destinations, "enabled_capabilities": enabled,
            })
            if trust is not None:
                result["selection"]["ssh_trust"] = trust
            if provision:
                result["selection"].update(
                    capabilities=[capability], mode="check" if self._task.check_mode else "apply",
                    management_ssh_port=destinations[0]["port"],
                    firewall_allow_ssh_from_anywhere=hosts[target].get("sp_ops_firewall_allow_ssh_from_anywhere", False),
                )
                if capability == "base":
                    result["selection"]["intended_change"] = (
                        "Install the acl package if it is missing, using existing APT metadata."
                    )
                elif capability == "time_sync":
                    intent = {
                        "stage": "Stage approved Chrony sources without reloading.",
                        "activate": "Activate staged sources on an isolated, synchronized Chrony daemon.",
                        "verify": "Verify effective synchronization and measured offset.",
                    }
                    result["selection"].update(
                        intended_change=intent[time_action],
                        ntp_policy=ntp_policy,
                        ntp_servers=hosts[target].get("sp_ops_ntp_servers", []),
                        ntp_pools=hosts[target].get("sp_ops_ntp_pools", []),
                        time_action=time_action,
                    )
                elif capability == "firewall":
                    result["selection"].update(
                        intended_change="Configure dual-stack UFW host and Docker ingress protection.",
                    )
                elif capability == "docker":
                    result["selection"].update(
                        intended_change="Install approved Docker packages and configure local-only administration.",
                        docker_log_max_size_mb=hosts[target].get("sp_ops_docker_log_max_size_mb", 20),
                        docker_log_max_files=hosts[target].get("sp_ops_docker_log_max_files", 5),
                    )
                elif capability == "security_updates":
                    result["selection"]["intended_change"] = (
                        "Configure daily unattended security updates without automatic reboot."
                    )
                elif capability == "logging":
                    result["selection"].update(
                        intended_change="Configure bounded persistent systemd journal storage.",
                        journal_max_use_mb=hosts[target].get("sp_ops_journal_max_use_mb", 256),
                    )
                elif capability == "dns_caching":
                    result["selection"].update(
                        intended_change=(
                            "Configure the existing systemd-resolved cache and retain "
                            "existing upstream, per-link and split-DNS settings."
                        ),
                        dns_stale_retention_seconds=hosts[target].get(
                            "sp_ops_dns_stale_retention_seconds", 0
                        ),
                    )
                    if dns_qualification:
                        result["selection"].update(
                            dns_qualification=True,
                            dns_qualification_id=uuid.uuid4().hex[:8],
                        )
            if report is not None:
                result["selection"]["preflight"] = report
                if report["prerequisite_errors"]:
                    result.update(failed=True, msg="One or more mandatory preflight prerequisites are missing.")
        except InvalidConfiguration as exc:
            result.update(failed=True, changed=False, msg=str(exc))
        return result
