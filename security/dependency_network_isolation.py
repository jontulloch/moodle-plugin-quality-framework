"""Verify Linux network namespace isolation for controlled offline scanner tests."""
import errno
import os
import re
import socket
from pathlib import Path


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


def probe_route(family, address):
    """UDP connect checks kernel routing without sending a payload or resolving DNS."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(address)
            except OSError as error:
                if error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    return "Unreachable"
                raise IsolationError("Unable to verify isolated network route") from None
    except OSError as error:
        if family == socket.AF_INET6 and error.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
            return "Unavailable"
        raise IsolationError("Unable to create route-check socket") from None
    raise IsolationError("Unexpected external network route")


def verify_network_isolation(parent_namespace):
    """Validate the running process; its scanner subprocess inherits this namespace."""
    validate_context(parent_namespace, os.readlink("/proc/self/ns/net"),
                     sorted(name for _, name in socket.if_nameindex()),
                     os.getresuid(), os.getresgid(), os.getgroups(),
                     Path("/proc/self/status").read_text(encoding="ascii"))
    # Documentation-only numeric IP addresses, no DNS, datagram payload or HTTP request.
    ipv4 = probe_route(socket.AF_INET, ("192.0.2.1", 9))
    ipv6 = probe_route(socket.AF_INET6, ("2001:db8::1", 9, 0, 0))
    return {"namespaceSeparated": True, "loopbackOnly": True, "unprivileged": True,
            "capabilitiesDropped": True, "noNewPrivileges": True,
            "ipv4Route": ipv4, "ipv6Route": ipv6}
