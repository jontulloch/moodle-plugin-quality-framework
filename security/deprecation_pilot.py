"""Bounded, advisory Moodle 5.2 deprecation pilot; no plugin execution."""
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from entrypoint_pilot import scan
from pilot_shared import ROOT, inspect

REVISION = "7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a"
SOURCE_PATH = "public/lib/deprecatedlib.php"
CATALOG_PATH = Path(__file__).with_name("deprecation_catalog.json")
SCOPE = "fixtures/local_qualitytest"

def load_catalog():
    raw = CATALOG_PATH.read_bytes()
    if len(raw) > 65536:
        raise ValueError("Oversized catalogue")
    data = json.loads(raw)
    if (data.get("schemaVersion") != 1 or data.get("sourceRevision") != REVISION
            or data.get("sourcePath") != SOURCE_PATH):
        raise ValueError("Invalid catalogue provenance")
    entries = data.get("entries")
    if not isinstance(entries, dict) or not 1 <= len(entries) <= 1000:
        raise ValueError("Invalid catalogue scope")
    for name, row in entries.items():
        if (not re.fullmatch(r"[a-z_][a-z0-9_]*", name)
                or not isinstance(row, dict)
                or set(row) != {"stage", "replacement", "sourceLine", "attributeSince", "issue"}
                or row["stage"] not in ("deprecated", "final-deprecated")
                or type(row["sourceLine"]) is not int or row["sourceLine"] < 1
                or not isinstance(row["replacement"], str) or not row["replacement"]
                or not isinstance(row["attributeSince"], str)
                or not re.fullmatch(r"[0-9]+\.[0-9]+", row["attributeSince"])
                or not isinstance(row["issue"], str) or not re.fullmatch(r"MDL-[0-9]+", row["issue"])):
            raise ValueError("Invalid catalogue entry")
    return entries, hashlib.sha256(raw).hexdigest()

def evaluate(entries=None):
    if entries is None:
        entries, _ = load_catalog()
    inventory = scan(SCOPE)
    paths = inventory["scannedPhp"]
    base = ROOT / SCOPE
    if len(paths) > 100 or sum((base / p).stat().st_size for p in paths) > 16000000:
        raise ValueError("Pilot scope exceeds budget")
    findings = []
    for path in paths:
        rows = inspect("deprecation_signals.php", base / path)
        if not isinstance(rows, list):
            raise ValueError("Invalid reference evidence")
        for row in rows:
            if (not isinstance(row, dict) or not isinstance(row.get("name"), str)
                    or row["name"] not in entries
                    or type(row.get("line")) is not int or row["line"] < 1
                    or row.get("qualification") not in ("explicit-global", "unqualified-candidate")):
                raise ValueError("Invalid reference evidence")
            metadata = {k: v for k, v in row.items() if k not in ("name", "line", "qualification")}
            if metadata != entries[row["name"]]:
                raise ValueError("Reference catalogue mismatch")
            findings.append({"path": path, **row})
    return {"scannedPhp": paths, "excludedPhp": inventory["excludedPhp"], "findings": findings}

def main():
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"schemaVersion": 2, "status": "Fail", "scope": SCOPE,
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "sourceRevision": REVISION,
              "sourcePath": SOURCE_PATH,
              "limitation": "Reviewed PHP global call-shaped references in one pinned core file; namespace resolution, aliases, indirect calls, class methods, other PHP/JS APIs, version ranges, reachability and runtime behaviour not established. Tests and vendored code excluded. Zero candidates is not compatibility approval."}
    try:
        entries, digest = load_catalog()
        result.update(catalogSize=len(entries), catalogSha256=digest)
        result.update(evaluate(entries))
        result["status"] = "Pass"  # Scan completed, not a compatibility verdict.
    except Exception as exc:
        result["error"] = type(exc).__name__
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "catalogSize": result.get("catalogSize"),
                      "candidates": len(result.get("findings", []))}))
    return result["status"] != "Pass"

if __name__ == "__main__":
    sys.exit(main())
