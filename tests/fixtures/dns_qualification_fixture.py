#!/usr/bin/python3
"""Loopback-isolated DNS fixture for the guarded live qualification play."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(os.environ.get("SP_OPS_DNS_FIXTURE_DIR", "/run/sp-ops-dns-qualification"))
COUNTERS = ROOT / "counters.json"
MODE = ROOT / "mode"
SNAPSHOT = ROOT / "snapshot.json"
CONFIG_DIR = Path("/run/systemd/resolved.conf.d")
CONFIG_FILE = CONFIG_DIR / "zzzz-sp-ops-dns-qualification.conf"
OVERLAY_MARKER = ROOT / "resolved-overlay-applied"
LINK = "spopsq0"
NAMESPACE = "spopsdnsq"
FIXTURE_UNIT = "sp-ops-dns-qualification-fixture.service"
WATCHDOG_TIMER = "sp-ops-dns-qualification-watchdog.timer"
TTL = 5
STALE_RETENTION = 30


def run(argv):
    try:
        return subprocess.run(
            argv, check=False, capture_output=True, text=True, timeout=15
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            argv, 124, "", "command timed out after 15 seconds"
        )


def write_atomic(path, content):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)


def encode_name(name):
    return b"".join(bytes((len(part),)) + part.encode("ascii") for part in name.split(".")) + b"\0"


def decode_question(packet):
    offset = 12
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("Compressed question names are not accepted")
        labels.append(packet[offset:offset + length].decode("ascii").lower())
        offset += length
    end = offset + 4
    return ".".join(labels), packet[12:end], struct.unpack("!HH", packet[offset:end])


def response(packet, question, qtype, mode):
    transaction = packet[:2]
    if mode == "servfail":
        return transaction + struct.pack("!HHHHH", 0x8182, 1, 0, 0, 0) + question
    if mode != "answer":
        return None
    if question[0:1] == b"\0":
        raise ValueError("Empty DNS question")
    if qtype != 1:
        return transaction + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + question

    qname, _, _ = decode_question(packet)
    if qname.startswith("missing."):
        zone = ".".join(qname.split(".")[1:])
        mname = encode_name("ns." + zone)
        rname = encode_name("hostmaster." + zone)
        soa_data = mname + rname + struct.pack("!IIIII", 1, 60, 60, 60, TTL)
        soa = (
            b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, TTL, len(soa_data))
            + soa_data
        )
        return (
            transaction + struct.pack("!HHHHH", 0x8183, 1, 0, 1, 0)
            + question + soa
        )

    address = "192.0.2.45" if qname.startswith("recovery.") else "192.0.2.44"
    answer = (
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, TTL, 4)
        + ipaddress.ip_address(address).packed
    )
    return (
        transaction + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        + question + answer
    )


def serve(address, suffix, port):
    counters = {}
    if COUNTERS.exists():
        counters = json.loads(COUNTERS.read_text(encoding="utf-8"))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    sock.settimeout(0.5)
    while True:
        try:
            packet, peer = sock.recvfrom(4096)
        except TimeoutError:
            continue
        qname, question, (qtype, qclass) = decode_question(packet)
        if qclass != 1 or not qname.endswith("." + suffix):
            continue
        mode = MODE.read_text(encoding="ascii").strip() if MODE.exists() else "answer"
        key = f"{qname}/{qtype}"
        row = counters.setdefault(key, {"queries": 0, "last_answer_monotonic_ns": 0})
        row["queries"] += 1
        row["last_mode"] = mode
        reply = response(packet, question, qtype, mode)
        if reply is not None:
            if qtype == 1 and not qname.startswith("missing.") and mode == "answer":
                row["last_answer_monotonic_ns"] = time.monotonic_ns()
            row["last_rcode"] = struct.unpack("!H", reply[2:4])[0] & 0xF
        else:
            row["last_rcode"] = None
        write_atomic(COUNTERS, json.dumps(counters, sort_keys=True))
        if reply is not None:
            sock.sendto(reply, peer)


def snapshot():
    commands = {
        "links": ["/usr/sbin/ip", "-j", "link", "show"],
        "addresses": ["/usr/sbin/ip", "-j", "address", "show"],
        "routes": ["/usr/sbin/ip", "-j", "route", "show", "table", "all"],
        "rules": ["/usr/sbin/ip", "-j", "rule", "show"],
        "resolved": ["/usr/bin/resolvectl", "status"],
        "effective": ["/usr/bin/systemd-analyze", "cat-config", "systemd/resolved.conf"],
    }
    state = {}
    for key, argv in commands.items():
        result = run(argv)
        if result.returncode:
            raise RuntimeError(f"Could not capture {key} state")
        state[key] = result.stdout
    for key, path in (
        ("resolv_conf", Path("/etc/resolv.conf")),
        ("nsswitch", Path("/etc/nsswitch.conf")),
    ):
        state[key] = path.read_bytes().hex()
    return state


def static_network_state(state):
    # Keep raw snapshots for diagnosis. Ignore only changing countdowns,
    # retaining permanent lifetimes and the presence of expiry attributes.
    result = state.copy()
    if "addresses" in state:
        addresses = json.loads(state["addresses"])
        for link in addresses:
            for address in link.get("addr_info", []):
                for key in ("valid_life_time", "preferred_life_time"):
                    value = address.get(key)
                    if type(value) is int and 0 <= value < 4294967295:
                        address[key] = "finite"
        result["addresses"] = addresses
    if "routes" in state:
        routes = json.loads(state["routes"])
        for route in routes:
            if type(route.get("expires")) is int and route["expires"] >= 0:
                route["expires"] = "finite"
        result["routes"] = routes
    return result


def cleanup(keep=False):
    errors = []

    def checked(label, argv):
        result = run(argv)
        if result.returncode:
            errors.append(label)

    active = run(["/usr/bin/systemctl", "is-active", "--quiet", FIXTURE_UNIT])
    if active.returncode == 0:
        checked("stop-fixture", ["/usr/bin/systemctl", "stop", FIXTURE_UNIT])
    elif active.returncode not in (3, 4):
        errors.append("inspect-stop-fixture")

    link = run(["/usr/sbin/ip", "-j", "link", "show", "dev", LINK])
    if link.returncode == 0:
        checked("revert-test-link", ["/usr/bin/resolvectl", "revert", LINK])

    overlay_state = None
    if OVERLAY_MARKER.exists():
        try:
            overlay_state = OVERLAY_MARKER.read_text(encoding="utf-8")
        except OSError:
            errors.append("inspect-runtime-config-marker")
        else:
            if overlay_state not in {"pending", "applied"}:
                errors.append("runtime-config-marker-drift")
    overlay_needs_reload = CONFIG_FILE.exists() or overlay_state == "applied"
    if CONFIG_FILE.exists():
        try:
            content = CONFIG_FILE.read_bytes()
        except OSError:
            errors.append("inspect-runtime-config")
        else:
            if not OVERLAY_MARKER.exists():
                errors.append("unexpected-runtime-config")
            elif content != b"[Resolve]\nCache=yes\nStaleRetentionSec=30\n":
                errors.append("runtime-config-drift")
            else:
                try:
                    CONFIG_FILE.unlink()
                except OSError:
                    errors.append("remove-runtime-config")
    if overlay_needs_reload and not errors:
        active = run(["/usr/bin/systemctl", "is-active", "--quiet", "systemd-resolved.service"])
        if active.returncode == 0:
            checked(
                "reload-or-restart-resolved",
                [
                    "/usr/bin/systemctl",
                    "reload-or-restart",
                    "systemd-resolved.service",
                ],
            )
            if not errors and OVERLAY_MARKER.exists():
                try:
                    OVERLAY_MARKER.unlink()
                except OSError:
                    errors.append("remove-runtime-config-marker")
        else:
            errors.append("inspect-resolved-service")
    elif overlay_state == "pending" and not errors:
        try:
            OVERLAY_MARKER.unlink()
        except OSError:
            errors.append("remove-runtime-config-marker")

    if link.returncode == 0:
        checked("remove-test-link", ["/usr/sbin/ip", "link", "delete", LINK])
    elif link.returncode not in (1, 2):
        errors.append("inspect-test-link")

    netns = run(["/usr/sbin/ip", "netns", "list"])
    if netns.returncode == 0 and any(
        line.split()[0] == NAMESPACE for line in netns.stdout.splitlines() if line.split()
    ):
        checked("remove-test-namespace", ["/usr/sbin/ip", "netns", "delete", NAMESPACE])
    elif netns.returncode:
        errors.append("inspect-test-namespace")

    before = None
    if SNAPSHOT.exists():
        try:
            before = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            errors.append("read-existing-state")
        try:
            if before is None:
                raise RuntimeError("Missing state snapshot")
            after = snapshot()
            if static_network_state(before) != static_network_state(after):
                errors.append("existing-network-or-resolver-state-drift")
        except (OSError, RuntimeError, json.JSONDecodeError):
            errors.append("verify-existing-state")

    if errors:
        print("DNS qualification cleanup failed: " + ", ".join(errors), file=sys.stderr)
        return 1
    active = run(["/usr/bin/systemctl", "is-active", "--quiet", WATCHDOG_TIMER])
    if active.returncode == 0:
        checked("stop-watchdog", ["/usr/bin/systemctl", "stop", WATCHDOG_TIMER])
    elif active.returncode not in (3, 4):
        errors.append("inspect-stop-watchdog")
    if errors:
        print("DNS qualification cleanup failed: " + ", ".join(errors), file=sys.stderr)
        return 1
    if not keep:
        marker = ROOT / "resolved-conf-dir-created"
        remove_config_dir = marker.exists()
        if ROOT.exists():
            try:
                shutil.rmtree(ROOT)
            except OSError:
                errors.append("remove-fixture-files")
        if remove_config_dir and CONFIG_DIR.exists():
            try:
                if not any(CONFIG_DIR.iterdir()):
                    CONFIG_DIR.rmdir()
            except OSError:
                errors.append("remove-empty-runtime-config-dir")
    if errors:
        print("DNS qualification cleanup failed: " + ", ".join(errors), file=sys.stderr)
        return 1
    return 0


def check_network(run_id):
    octet = int(run_id[:2], 16)
    last = (int(run_id[2:4], 16) // 4) * 4
    network = ipaddress.ip_network(f"198.18.{octet}.{last}/30")
    addresses_result = run(["/usr/sbin/ip", "-j", "address", "show"])
    routes_result = run(["/usr/sbin/ip", "-j", "route", "show", "table", "all"])
    if addresses_result.returncode or routes_result.returncode:
        raise RuntimeError("Could not verify the temporary fixture subnet is free")
    addresses = json.loads(addresses_result.stdout)
    routes = json.loads(routes_result.stdout)
    for link in addresses:
        for address in link.get("addr_info", []):
            if ipaddress.ip_interface(
                f"{address['local']}/{address['prefixlen']}"
            ).network.overlaps(network):
                raise RuntimeError("Temporary fixture subnet overlaps an interface address")
    for route in routes:
        destination = route.get("dst")
        if destination and destination != "default":
            if ipaddress.ip_network(destination, strict=False).overlaps(network):
                raise RuntimeError("Temporary fixture subnet overlaps an existing route")
    print(json.dumps({
        "network": str(network),
        "host_address": str(network.network_address + 1),
        "namespace_address": str(network.network_address + 2),
    }, sort_keys=True))


def run_client(name, timeout):
    started = time.monotonic()
    started_ns = time.monotonic_ns()
    try:
        result = subprocess.run(
            ["/usr/bin/getent", "ahostsv4", name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        result_data = {
            "returncode": result.returncode,
            "duration_seconds": time.monotonic() - started,
            "start_monotonic_ns": started_ns,
            "end_monotonic_ns": time.monotonic_ns(),
            "stdout": result.stdout.strip(),
        }
    except subprocess.TimeoutExpired:
        result_data = {
            "returncode": 124,
            "duration_seconds": time.monotonic() - started,
            "start_monotonic_ns": started_ns,
            "end_monotonic_ns": time.monotonic_ns(),
            "stdout": "",
            "timed_out": True,
        }
    counters = json.loads(COUNTERS.read_text(encoding="utf-8"))
    counter = counters.get(f"{name.rstrip('.')}/1")
    if counter is None:
        raise RuntimeError("DNS fixture did not record the application query")
    result_data["fixture_counter"] = counter
    return result_data


def set_mode(value):
    if value not in {"answer", "servfail", "drop"}:
        raise ValueError("invalid fixture mode")
    write_atomic(MODE, value)


def require(condition, check):
    if not condition:
        raise RuntimeError(f"DNS qualification failed: {check}")


def expired_seconds(result, warm):
    return (
        result["start_monotonic_ns"]
        - warm["fixture_counter"]["last_answer_monotonic_ns"]
        - TTL * 1_000_000_000
    ) / 1_000_000_000


def qualify(domain):
    report = {}
    positive = f"positive.{domain}."
    first = run_client(positive, 15)
    require(
        first["returncode"] == 0
        and "192.0.2.44" in first["stdout"]
        and first["fixture_counter"]["queries"] == 1
        and first["fixture_counter"]["last_rcode"] == 0,
        "first positive NSS lookup",
    )
    hit = run_client(positive, 15)
    require(
        hit["returncode"] == 0 and hit["fixture_counter"]["queries"] == 1,
        "positive cache hit before TTL expiry",
    )
    time.sleep(TTL + 1)
    expired = run_client(positive, 15)
    require(
        expired["returncode"] == 0
        and expired["fixture_counter"]["queries"] == 2,
        "positive TTL expiry",
    )
    report["positive"] = {
        "first": first,
        "cache_hit": hit,
        "after_ttl": expired,
        "ttl_seconds": TTL,
    }

    negative = f"missing.{domain}."
    first = run_client(negative, 15)
    require(
        first["returncode"] != 0
        and first["fixture_counter"]["queries"] == 1
        and first["fixture_counter"]["last_rcode"] == 3,
        "first negative NSS lookup returns fixture NXDOMAIN",
    )
    hit = run_client(negative, 15)
    require(
        hit["returncode"] != 0 and hit["fixture_counter"]["queries"] == 1,
        "negative cache hit before SOA TTL expiry",
    )
    time.sleep(TTL + 1)
    expired = run_client(negative, 15)
    require(
        expired["returncode"] != 0
        and expired["fixture_counter"]["queries"] == 2
        and expired["fixture_counter"]["last_rcode"] == 3,
        "negative SOA TTL expiry",
    )
    report["negative"] = {
        "first": first,
        "cache_hit": hit,
        "after_ttl": expired,
        "soa_ttl_seconds": TTL,
    }

    stale_name = f"stale.{domain}."
    warm = run_client(stale_name, 15)
    require(
        warm["returncode"] == 0
        and warm["fixture_counter"]["last_answer_monotonic_ns"] > 0,
        "stale test record warm-up",
    )
    time.sleep(TTL + 1)
    set_mode("servfail")
    stale = run_client(stale_name, 15)
    stale_elapsed = expired_seconds(stale, warm)
    require(
        stale["returncode"] == 0
        and "192.0.2.44" in stale["stdout"]
        and 0 <= stale_elapsed < STALE_RETENTION
        and stale["fixture_counter"]["queries"] == 2
        and stale["fixture_counter"]["last_mode"] == "servfail"
        and stale["fixture_counter"]["last_rcode"] == 2,
        "stale answer during upstream SERVFAIL",
    )
    time.sleep(20)
    near_limit = run_client(stale_name, 15)
    near_elapsed = expired_seconds(near_limit, warm)
    require(
        near_limit["returncode"] == 0
        and 20 <= near_elapsed < STALE_RETENTION
        and near_limit["fixture_counter"]["queries"] >= 2,
        "stale answer near retention limit",
    )
    time.sleep(12)
    after_retention = run_client(stale_name, 15)
    expired_elapsed = expired_seconds(after_retention, warm)
    require(
        after_retention["returncode"] != 0
        and expired_elapsed >= STALE_RETENTION
        and after_retention["fixture_counter"]["queries"]
        > near_limit["fixture_counter"]["queries"]
        and after_retention["fixture_counter"]["last_rcode"] == 2,
        "stale answer expires after retention limit",
    )
    report["stale"] = {
        "first_stale_elapsed_seconds": stale_elapsed,
        "near_limit_elapsed_seconds": near_elapsed,
        "after_retention_elapsed_seconds": expired_elapsed,
        "retention_seconds": STALE_RETENTION,
        "first_stale_result": stale,
        "near_limit_result": near_limit,
        "expired_result": after_retention,
    }

    set_mode("answer")
    recovery_name = f"recovery.{domain}."
    warm = run_client(recovery_name, 15)
    require(
        warm["returncode"] == 0 and "192.0.2.45" in warm["stdout"],
        "recovery test record warm-up",
    )
    time.sleep(TTL + 1)
    set_mode("drop")
    try:
        timeout = run_client(recovery_name, 45)
    finally:
        set_mode("answer")
    require(
        timeout["duration_seconds"] <= 45
        and timeout["fixture_counter"]["queries"] > warm["fixture_counter"]["queries"]
        and timeout["fixture_counter"]["last_mode"] == "drop",
        "bounded silent-upstream timeout",
    )
    recovered_name = f"recovered.{domain}."
    recovered = run_client(recovered_name, 15)
    require(
        recovered["returncode"] == 0
        and "192.0.2.44" in recovered["stdout"]
        and recovered["fixture_counter"]["queries"] == 1
        and recovered["fixture_counter"]["last_mode"] == "answer"
        and recovered["fixture_counter"]["last_rcode"] == 0,
        "fresh answer after upstream recovery",
    )
    report["upstream_timeout"] = timeout
    report["recovery"] = recovered
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action",
        choices=(
            "serve", "snapshot", "mode", "cleanup", "client", "network", "qualify"
        ),
    )
    parser.add_argument("value", nargs="?")
    parser.add_argument("extra", nargs="?")
    parser.add_argument("--timeout", type=float, default=45)
    parser.add_argument("--port", type=int, default=53)
    args = parser.parse_args()

    if args.action == "serve":
        if not args.value or not args.extra:
            parser.error("serve requires the namespace DNS address and suffix")
        serve(args.value, args.extra, args.port)
    elif args.action == "snapshot":
        if args.value != "before":
            parser.error("snapshot supports only the before state")
        SNAPSHOT.write_text(json.dumps(snapshot(), sort_keys=True), encoding="utf-8")
    elif args.action == "mode":
        try:
            set_mode(args.value)
        except ValueError as exc:
            parser.error(str(exc))
    elif args.action == "cleanup":
        raise SystemExit(cleanup(keep=args.value == "keep"))
    elif args.action == "network":
        if not args.value:
            parser.error("network requires the qualification id")
        try:
            check_network(args.value)
        except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(1) from exc
    elif args.action == "client":
        print(json.dumps(run_client(args.value, args.timeout), sort_keys=True))
    elif args.action == "qualify":
        if not args.value:
            parser.error("qualify requires the test suffix")
        try:
            print(json.dumps(qualify(args.value), sort_keys=True))
        except (OSError, RuntimeError, json.JSONDecodeError) as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
