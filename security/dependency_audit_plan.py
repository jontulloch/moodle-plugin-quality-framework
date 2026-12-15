"""Offline advisory assessment planning. Never invokes a package manager or network."""
import argparse
import json
import os
import subprocess
from collections import Counter
from pathlib import Path, PurePosixPath
from dependency_inventory_validate import validate, MAX_ARTIFACT_BYTES
from dependency_packages import parse_json

TOOLS = {"composer": "Composer Audit", "npm": "npm Audit"}
ASSURANCE = "Review required; planning only, no vulnerability assessment performed"


def plan(data):
    """Plan from an already validated inventory; each discovered source accounted for."""
    records = {r["path"]: r for r in data["records"]}
    coverage = {r["source"]: r["status"] for r in data["extraction"]}
    owners = Counter(lock for r in records.values() if r["kind"] == "manifest"
                     for lock in r["lockCandidates"])
    accounted = set()
    entries = []

    def add(sources, ecosystem, decision, reason, tool=None):
        entries.append({"sources": sources, "ecosystem": ecosystem, "decision": decision,
                        "reason": reason, "tool": tool, "executionAuthorized": False})
        accounted.update(sources)

    for path, row in sorted(records.items()):
        if row["kind"] != "manifest":
            continue
        ecosystem = row["ecosystem"]
        locks = row["lockCandidates"]
        tool = TOOLS.get(ecosystem)
        if not tool:
            add([path], ecosystem, "Deferred", "Ecosystem assessment deferred")
            continue
        if coverage.get(path) != "Extracted":
            add([path], ecosystem, "Withheld", "Manifest extraction incomplete or unsafe", tool)
            continue
        if len(locks) != 1:
            add([path], ecosystem, "Withheld",
                "No tracked lock candidate" if not locks else "Ambiguous tracked lock candidates", tool)
            continue
        lock = locks[0]
        if (owners[lock] != 1 or lock not in records or records[lock]["kind"] != "lock"
                or records[lock]["ecosystem"] != ecosystem
                or PurePosixPath(lock).parent != PurePosixPath(path).parent):
            add([path], ecosystem, "Withheld", "Lock pairing not unique or inconsistent", tool)
            continue
        if coverage.get(lock) != "Extracted":
            add([path, lock], ecosystem, "Withheld", "Lock extraction incomplete or unsafe", tool)
            continue
        if PurePosixPath(path).parent == PurePosixPath("."):
            add([path, lock], ecosystem, "Existing root audit",
                "Existing root workflow owns this scope; result not established by plan", tool)
        else:
            add([path, lock], ecosystem, "Candidate",
                "Supported pair extracted; lock freshness, tool safety and egress approval still required", tool)
    for path, row in sorted(records.items()):
        if path in accounted:
            continue
        ecosystem = row["ecosystem"]
        if row["kind"] == "lock":
            add([path], ecosystem, "Withheld" if ecosystem in TOOLS else "Deferred",
                "No eligible unique manifest pairing" if ecosystem in TOOLS else "Ecosystem assessment deferred",
                TOOLS.get(ecosystem))
        else:
            add([path], ecosystem, "Deferred", "Specialist assessment or unsupported format")
    if accounted != set(records):
        raise ValueError("Incomplete plan coverage")
    return entries, dict(sorted(Counter(e["decision"] for e in entries).items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    result = {"schemaVersion": 1, **identity, "status": "Fail", "assurance": ASSURANCE,
              "entries": [], "decisionCounts": {}, "blockers": []}
    try:
        if args.inventory.is_symlink() or not args.inventory.is_file():
            raise ValueError("Unsafe inventory")
        with args.inventory.open("rb") as handle:
            raw = handle.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError("Oversized inventory")
        data = parse_json(raw.decode("utf-8"))
        blockers, _ = validate(data, args.root, identity)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=args.root,
                                           timeout=30, text=True).strip()
        if revision != identity["testedRevision"]:
            blockers.append("Checkout revision does not match CI identity")
        if blockers:
            result["blockers"] = blockers
        else:
            result["entries"], result["decisionCounts"] = plan(data)
            result["status"] = "Planned"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        result["blockers"] = ["Inventory unavailable or audit planning could not complete"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Dependency audit planning:", result["status"])
    print("Audit plan decisions:", json.dumps(result["decisionCounts"], sort_keys=True))
    return 0 if result["status"] == "Planned" else 1


if __name__ == "__main__":
    raise SystemExit(main())
