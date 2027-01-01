"""Compare bounded schema fingerprints and functional results from two isolated v2 installs."""
import json
import os
import re
import sys
from pathlib import Path

from plugin_upgrade import SOURCE

STAGES = ("PRIOR_UPGRADE", "UPGRADED_PARITY", "FRESH_CORE", "FRESH_PLUGIN", "FRESH_PARITY")
CHECKS = ("schemaVerified", "createReadVerified", "defaultVerified", "updateVerified",
          "deleteVerified", "runtimeVerified")
KEYS = set(CHECKS + ("phase", "branch", "moodleBuild", "moodleRelease", "phpVersion",
                     "databaseVersion", "pluginVersion", "supportedRange", "schemaDigest"))


def valid(record, phase):
    return (isinstance(record, dict) and set(record) == KEYS and record["phase"] == phase
            and record["branch"] == 502 and record["moodleBuild"] == "2026042006.02"
            and record["moodleRelease"] == "5.2.6+ (Build: 20261215)"
            and record["pluginVersion"] == "2026120401" and record["supportedRange"] == [502, 502]
            and isinstance(record["phpVersion"], str) and len(record["phpVersion"]) <= 100
            and re.fullmatch(r"8\.3\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", record["phpVersion"])
            and isinstance(record["databaseVersion"], str) and len(record["databaseVersion"]) <= 100
            and re.fullmatch(r"11\.4\.\d+(?:[-+][A-Za-z0-9.+~_-]+)?", record["databaseVersion"])
            and isinstance(record["schemaDigest"], str) and re.fullmatch(r"[a-f0-9]{64}", record["schemaDigest"])
            and all(record[k] is True for k in CHECKS))


def evidence(env, prior, upgraded, fresh):
    checkpoints = {k: env.get(k) if env.get(k) in ("success", "failure", "skipped", "cancelled")
                   else "unknown" for k in STAGES}
    rev, run, attempt = (env.get(k, "") for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    provenance = bool(re.fullmatch(r"[a-f0-9]{40}", rev)
                      and re.fullmatch(r"[1-9][0-9]*", run)
                      and re.fullmatch(r"[1-9][0-9]*", attempt)
                      and env.get("SOURCE_REVISION") == env.get("ACTUAL_SOURCE") == SOURCE)
    prior_ok = (provenance and isinstance(prior, dict) and prior.get("schemaVersion") == 1
                and prior.get("scope") == "advisory-synthetic-plugin-upgrade"
                and prior.get("component") == "local_qualityupgrade"
                and prior.get("status") == "Pass" and prior.get("testedRevision") == rev
                and prior.get("runId") == run and prior.get("runAttempt") == attempt
                and prior.get("sourceRevision") == prior.get("actualSourceRevision") == SOURCE
                and checkpoints["PRIOR_UPGRADE"] == "success")
    status, equal = "Untested", None
    if prior_ok:
        if checkpoints["UPGRADED_PARITY"] == "failure":
            status = "Fail"
        elif checkpoints["UPGRADED_PARITY"] == "success" and valid(upgraded, "upgraded"):
            if checkpoints["FRESH_CORE"] == "success":
                if checkpoints["FRESH_PLUGIN"] == "failure" or checkpoints["FRESH_PARITY"] == "failure":
                    status = "Fail"
                elif checkpoints["FRESH_PLUGIN"] == checkpoints["FRESH_PARITY"] == "success" and valid(fresh, "fresh"):
                    if all(upgraded[k] == fresh[k] for k in ("phpVersion", "databaseVersion")):
                        equal = upgraded["schemaDigest"] == fresh["schemaDigest"]
                        status = "Pass" if equal else "Fail"
    return {"schemaVersion": 1, "scope": "advisory-synthetic-plugin-install-parity",
            "component": "local_qualityupgrade", "testedRevision": rev if re.fullmatch(r"[a-f0-9]{40}", rev) else "",
            "runId": run if re.fullmatch(r"[1-9][0-9]*", run) else "",
            "runAttempt": attempt if re.fullmatch(r"[1-9][0-9]*", attempt) else "",
            "sourceRevision": SOURCE, "actualSourceRevision": SOURCE if env.get("ACTUAL_SOURCE") == SOURCE else None,
            "status": status, "checkpoints": checkpoints, "priorUpgradeVerified": bool(prior_ok),
            "schemaEquivalent": equal, "selectedBehaviorEquivalent": True if status == "Pass" else None,
            "runtime": {k: upgraded[k] for k in ("branch", "moodleBuild", "moodleRelease", "phpVersion",
                        "databaseVersion", "pluginVersion")} if status == "Pass" else None,
            "overallCompatibility": "Untested", "realPluginParity": "Untested",
            "limitation": "One synthetic table on MariaDB; selected schema metadata and CRUD/default/privacy operations only. Historical rows intentionally differ."}


def read_record(path):
    try:
        if path.is_file() and path.stat().st_size <= 8192:
            return json.loads(path.read_bytes())
    except (OSError, ValueError):
        pass
    return None


def main():
    prior, upgraded, fresh, output = map(Path, sys.argv[1:])
    result = evidence(os.environ, read_record(prior), read_record(upgraded), read_record(fresh))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = ["### Advisory fresh vs upgraded plugin parity", "",
             "Selected parity result: **" + result["status"] + "**.",
             "Real plugin parity and overall compatibility remain Untested.", ""]
    lines.extend("- " + key + ": " + value for key, value in result["checkpoints"].items())
    if result["status"] == "Pass":
        lines.append("\nActual table metadata and selected runtime behavior equivalent; original records separately verified.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
