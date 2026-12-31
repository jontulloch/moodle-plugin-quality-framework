"""Bounded, advisory Moodle 5.2 deprecation pilot; no plugin execution."""
import json
import os
import sys
from pathlib import Path
from entrypoint_pilot import scan
from pilot_shared import ROOT, inspect

REVISION = "7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a"
SCOPE = "fixtures/local_qualitytest"
NAMES = frozenset(("get_plugin_types", "get_plugin_list", "get_plugin_directory",
                   "disable_output_buffering", "calendar_sub_month", "calendar_add_month",
                   "file_encode_url", "badges_get_default_issuer"))

def evaluate():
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
            if (not isinstance(row, dict) or row.get("name") not in NAMES
                    or type(row.get("line")) is not int or row["line"] < 1
                    or row.get("qualification") not in ("explicit-global", "unqualified-candidate")
                    or row.get("stage") not in ("deprecated", "final-deprecated")
                    or type(row.get("sourceLine")) is not int or row["sourceLine"] < 1
                    or not isinstance(row.get("replacement"), str)):
                raise ValueError("Invalid reference evidence")
            findings.append({"path": path, **row})
    return {"scannedPhp": paths, "excludedPhp": inventory["excludedPhp"], "findings": findings}

def main():
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"schemaVersion": 1, "status": "Fail", "scope": SCOPE,
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "sourceRevision": REVISION,
              "sourcePath": "public/lib/deprecatedlib.php", "catalogSize": len(NAMES),
              "limitation": "Eight selected PHP global call-shaped references only; namespace resolution, aliases, indirect calls, class methods, other PHP/JS APIs, version ranges, reachability and runtime behaviour not established. Tests and vendored code excluded. Zero candidates is not compatibility approval."}
    try:
        result.update(evaluate())
        result["status"] = "Pass"  # Scan completed, not a compatibility verdict.
    except Exception as exc:
        result["error"] = type(exc).__name__
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "candidates": len(result.get("findings", []))}))
    return result["status"] != "Pass"

if __name__ == "__main__":
    sys.exit(main())
