"""Verify Linux network namespace isolation for controlled offline scanner tests."""
import ipaddress
import json
import os
import re
import socket
import subprocess
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError


class IsolationError(ValueError):
    """Fixed diagnostic; do not retain host or network details."""


def validate_context(parent_namespace, current_namespace, interfaces, uids, gids, groups, status):
    """Require a new namespace containing only loopback and no retained privilege."""
    if not all(isinstance(n, str) and re.fullmatch(r"net:\[\d+\]", n)
               for n in (parent_namespace, current_namespace)):
        raise IsolationError("Invalid network namespace identity")
    if current_namespace == parent_namespace:
        raise IsolationError("Scanner process is still in the parent network namespace")
    if interfaces != ["lo"]:
        raise IsolationError("Isolated namespace has unexpected network interfaces")
    if (len(uids) != 3 or len(gids) != 3 or min(uids) <= 0 or min(gids) <= 0
            or len(set(uids)) != 1 or len(set(gids)) != 1 or groups):
        raise IsolationError("Scanner process retains elevated or supplementary identity")
    fields = {}
    for line in status.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key] = value.strip()
    if fields.get("NoNewPrivs") != "1" or not all(
            re.fullmatch(r"0+", fields.get(k, "")) for k in
            ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
        raise IsolationError("Scanner process retains privileges or capability escalation")


MAX_ROUTE_EVIDENCE = 16_384


def validate_routes(raw, family):
    """Require every route to be explicitly rejecting or restricted to loopback."""
    if family not in (4, 6) or len(raw) > MAX_ROUTE_EVIDENCE:
        raise IsolationError("Unsupported or oversized route evidence")
    label = "IPv" + str(family)
    try:
        routes = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        raise IsolationError(label + " route evidence is malformed") from None
    if not isinstance(routes, list) or len(routes) > 64:
        raise IsolationError(label + " route evidence is incomplete or unexpected")
    loopback = ipaddress.ip_network("127.0.0.0/8" if family == 4 else "::1/128")
    for route in routes:
        if (not isinstance(route, dict) or route.get("dev") not in (None, "lo")
                or any(key in route for key in ("gateway", "via", "nexthops", "nhid", "encap", "multipath"))):
            raise IsolationError(label + " unexpected external or indirect route")
        kind = route.get("type", "unicast")
        if kind in ("unreachable", "blackhole", "prohibit", "throw"):
            continue
        if kind not in ("local", "broadcast", "unicast") or route.get("dev") != "lo":
            raise IsolationError(label + " unexpected non-loopback route")
        destination = route.get("dst")
        if not isinstance(destination, str):
            raise IsolationError(label + " unexpected route destination")
        try:
            prefix = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            raise IsolationError(label + " unexpected route destination") from None
        if prefix.version != family or not prefix.subnet_of(loopback):
            raise IsolationError(label + " unexpected non-loopback route")
    return {"status": "No external route", "entryCount": len(routes)}


def inspect_routes(family):
    """Read all kernel routing tables; never open a connection to a destination."""
    if family not in (4, 6):
        raise IsolationError("Unsupported route address family")
    label = "IPv" + str(family)
    try:
        raw, stderr, code, _ = capture(
            ["/usr/sbin/ip", "-j", "-" + str(family), "route", "show", "table", "all"],
            cwd=Path.cwd(), env={"PATH": os.defpath, "LC_ALL": "C"}, timeout=5)
    except (OSError, subprocess.SubprocessError, CaptureLimitError):
        raise IsolationError(label + " route table inspection unavailable") from None
    if code != 0 or stderr:
        raise IsolationError(label + " route table inspection unsuccessful")
    return validate_routes(raw, family)


def verify_network_isolation(parent_namespace):
    """Validate the running process; its scanner subprocess inherits this namespace."""
    validate_context(parent_namespace, os.readlink("/proc/self/ns/net"),
                     sorted(name for _, name in socket.if_nameindex()),
                     os.getresuid(), os.getresgid(), os.getgroups(),
                     Path("/proc/self/status").read_text(encoding="ascii"))
    ipv4 = inspect_routes(4)
    ipv6 = inspect_routes(6)
    return {"namespaceSeparated": True, "loopbackOnly": True, "unprivileged": True,
            "capabilitiesDropped": True, "noNewPrivileges": True,
            "ipv4Route": ipv4, "ipv6Route": ipv6}
