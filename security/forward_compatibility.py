"""Bounded advisory forward compatibility preflight; never executes plugin code."""
import hashlib
import json
import os
import re
import sys
from decimal import Decimal
from pathlib import Path

from entrypoint_pilot import scan
from pilot_shared import ROOT, inspect

CATALOGUE = ROOT / "security/forward_compatibility_targets.json"
SCOPE = "fixtures/local_qualitytest"
CONTROL = ROOT / "security/fixtures/forward-compatibility"


def targets():
    raw = CATALOGUE.read_bytes()
    data = json.loads(raw)
    if data.get("schemaVersion") != 1 or [t["branch"] for t in data["targets"]] != [503, 600]:
        raise ValueError("Invalid target catalogue")
    return data, hashlib.sha256(raw).hexdigest()


def valid_metadata(meta):
    return (isinstance(meta, dict) and set(meta) <= {"requires", "supported", "incompatible"}
            and ("requires" not in meta or isinstance(meta["requires"], str)
                 and re.fullmatch(r"[1-9][0-9]{9}(?:\.[0-9]{1,2})?", meta["requires"]))
            and ("supported" not in meta or isinstance(meta["supported"], list)
                 and len(meta["supported"]) == 2
                 and all(type(x) is int and 100 <= x <= 999 for x in meta["supported"])
                 and meta["supported"][0] <= meta["supported"][1])
            and ("incompatible" not in meta or type(meta["incompatible"]) is int
                 and 100 <= meta["incompatible"] <= 999))


def assess_metadata(meta, target):
    if not valid_metadata(meta):
        raise ValueError("Invalid metadata")
    branch = target["branch"]
    if "requires" in meta and Decimal(meta["requires"]) > Decimal(target["build"]):
        return "minimum-not-met"
    if "incompatible" in meta and branch >= meta["incompatible"]:
        return "declared-incompatible"
    if "supported" in meta and not meta["supported"][0] <= branch <= meta["supported"][1]:
        return "outside-declared-range"
    if "supported" not in meta or "requires" not in meta:
        return "declaration-incomplete"
    return "within-declared-range"


def file_review(path, version=False):
    value = inspect("forward_compatibility_signals.php", path, "version" if version else "source")
    if not isinstance(value, dict) or set(value) != {"metadata", "findings"}:
        raise ValueError("Invalid scanner output")
    if (version and not valid_metadata(value["metadata"])) or (not version and value["metadata"] is not None):
        raise ValueError("Invalid metadata")
    findings = value["findings"]
    if not isinstance(findings, list) or any(
            not isinstance(f, dict) or set(f) != {"rule", "line"} or f["rule"] != "cfg-httpswwwroot"
            or type(f["line"]) is not int or f["line"] < 1 for f in findings):
        raise ValueError("Invalid finding")
    return value


def controls():
    pos = file_review(CONTROL / "positive.php", True)
    neg = file_review(CONTROL / "negative.php", True)
    if pos != {"metadata": {"requires": "2026042000.01", "supported": [502, 503], "incompatible": 600},
               "findings": [{"rule": "cfg-httpswwwroot", "line": 5}]}:
        return False
    if neg != {"metadata": {"requires": "2026042000", "supported": [502, 502]}, "findings": []}:
        return False
    try:
        file_review(CONTROL / "dynamic.php", True)
    except ValueError:
        return True
    return False


def normal_review(data):
    paths = scan(SCOPE)["scannedPhp"]
    base = ROOT / SCOPE
    if ("version.php" not in paths or len(paths) > 100
            or sum((base / p).stat().st_size for p in paths) > 5_000_000):
        raise ValueError("Invalid normal scope")
    findings = []
    meta = None
    rule = data["rules"][0]
    for path in paths:
        value = file_review(base / path, path == "version.php")
        if path == "version.php":
            meta = value["metadata"]
        findings.extend({"path": path, "line": f["line"], "rule": f["rule"],
                         "targetBranch": rule["targetBranch"]} for f in value["findings"])
    return {"scannedPhp": paths, "metadata": meta, "findings": findings,
            "targets": [{"branch": target["branch"], "declaration": assess_metadata(meta, target),
                         "runtime": "Untested"} for target in data["targets"]]}


def valid_report(record, env):
    data, digest = targets()
    if not isinstance(record, dict) or not (
        record.get("schemaVersion") == 1 and record.get("status") == "Pass"
        and record.get("scope") == SCOPE and record.get("controlsPassed") is True
        and record.get("testedRevision") == env.get("GITHUB_SHA")
        and record.get("runId") == env.get("GITHUB_RUN_ID")
        and record.get("runAttempt") == env.get("GITHUB_RUN_ATTEMPT")
        and all(isinstance(record.get(k), str) and re.fullmatch(pattern, record[k])
                for k, pattern in (("testedRevision", r"[a-f0-9]{40}"), ("runId", r"[1-9][0-9]*"),
                                   ("runAttempt", r"[1-9][0-9]*")))
        and record.get("catalogSha256") == digest):
        return False
    normal = record.get("normal")
    if not isinstance(normal, dict) or not valid_metadata(normal.get("metadata")):
        return False
    paths, findings = normal.get("scannedPhp"), normal.get("findings")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
        return False
    if len(paths) != len(set(paths)) or "version.php" not in paths or not isinstance(findings, list):
        return False
    if any(not isinstance(f, dict) or f.get("path") not in paths or f.get("rule") != "cfg-httpswwwroot"
           or f.get("targetBranch") != 600 or type(f.get("line")) is not int or f["line"] < 1 for f in findings):
        return False
    return normal.get("targets") == [
        {"branch": t["branch"], "declaration": assess_metadata(normal["metadata"], t), "runtime": "Untested"}
        for t in data["targets"]]


def main():
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"schemaVersion": 1, "scope": SCOPE, "testedRevision": os.getenv("GITHUB_SHA", ""),
              "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""),
              "status": "Fail"}
    try:
        data, digest = targets()
        result["catalogSha256"] = digest
        result["controlsPassed"] = controls()
        if not result["controlsPassed"]:
            raise ValueError("Control mismatch")
        result["normal"] = normal_review(data)
        result["status"] = "Pass"
        if not valid_report(result, os.environ):
            raise ValueError("Invalid report")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        result.update(status="Fail", error=type(exc).__name__)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "controlsPassed": result.get("controlsPassed"),
                      "targets": result.get("normal", {}).get("targets"),
                      "candidates": len(result.get("normal", {}).get("findings", []))}))
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
