"""Offline advisory planner for two manually reviewed plugin revision descriptors.

This does not fetch, authenticate, execute or modify either revision.
"""
import json
import re
import sys
from decimal import Decimal

MAX_BYTES = 16384
CORE = {"revision": "2aca889994f665a889f2264ad4123e257ce08b54",
        "branch": 502, "build": "2026042006.02"}
KEYS = {"revision", "component", "version", "requires", "supported",
        "incompatible", "installXml", "upgradePhp"}
SHA = re.compile(r"[a-f0-9]{40}")
BUILD = re.compile(r"[1-9][0-9]{9}(?:\.[0-9]{1,2})?")
COMPONENT = re.compile(r"[a-z][a-z0-9]*_[a-z][a-z0-9_]{0,80}")


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def branch(value):
    return type(value) is int and 100 <= value <= 999


def descriptor(value):
    if not isinstance(value, dict) or set(value) != KEYS:
        return False
    supported = value["supported"]
    incompatible = value["incompatible"]
    return (matches(SHA, value["revision"]) and matches(COMPONENT, value["component"])
            and matches(BUILD, value["version"]) and matches(BUILD, value["requires"])
            and isinstance(supported, list) and len(supported) == 2
            and all(branch(x) for x in supported) and supported[0] <= supported[1]
            and (incompatible is None or branch(incompatible))
            and all(value[k] is None or matches(SHA, value[k])
                    for k in ("installXml", "upgradePhp")))


def compare_blob(old, new):
    if old is None and new is None:
        return "absent-both"
    if old == new:
        return "unchanged"
    if old is None:
        return "added"
    if new is None:
        return "removed"
    return "changed"


def assess(data):
    result = {"schemaVersion": 1, "scope": "advisory-reviewed-upgrade-route",
              "core": dict(CORE), "preflight": "Untested", "route": None,
              "reasons": [], "fileSignals": None, "sourceAuthenticity": "Untested",
              "runtimeUpgrade": "Untested", "schemaMigration": "Untested",
              "overallCompatibility": "Untested"}
    if (not isinstance(data, dict) or set(data) != {"source", "target"}
            or not all(descriptor(data[k]) for k in ("source", "target"))):
        result["reasons"] = ["invalid-or-incomplete-reviewed-descriptors"]
        return result
    old, new = data["source"], data["target"]
    result["route"] = {"source": {k: old[k] for k in ("revision", "component", "version")},
                       "target": {k: new[k] for k in ("revision", "component", "version")}}
    reasons = result["reasons"]
    if old["component"] != new["component"]:
        reasons.append("component-mismatch")
    if old["revision"] == new["revision"]:
        reasons.append("same-revision")
    if Decimal(old["version"]) >= Decimal(new["version"]):
        reasons.append("target-version-not-higher")
    for role, meta in (("source", old), ("target", new)):
        if Decimal(meta["requires"]) > Decimal(CORE["build"]):
            reasons.append(role + "-minimum-core-not-met")
        if not meta["supported"][0] <= CORE["branch"] <= meta["supported"][1]:
            reasons.append(role + "-outside-declared-range")
        if meta["incompatible"] is not None and CORE["branch"] >= meta["incompatible"]:
            reasons.append(role + "-declared-incompatible")
    result["fileSignals"] = {k: compare_blob(old[k], new[k])
                             for k in ("installXml", "upgradePhp")}
    result["preflight"] = "Fail" if reasons else "Partial"
    if not reasons:
        signals = result["fileSignals"].values()
        reasons.append("review-migration-path-and-savepoints" if any(
            s in ("added", "removed", "changed") for s in signals)
            else "no-change-to-selected-schema-or-upgrade-files")
        reasons.append("manual-runtime-test-plan-required")
    return result


def unique_object(pairs):
    value = {}
    for name, item in pairs:
        if name in value:
            raise ValueError("duplicate key")
        value[name] = item
    return value


def read_input(stream):
    try:
        raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return None
        return json.loads(raw, object_pairs_hook=unique_object)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None


def main():
    result = assess(read_input(sys.stdin.buffer))
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"Partial": 0, "Fail": 1, "Untested": 2}[result["preflight"]]


if __name__ == "__main__":
    sys.exit(main())
