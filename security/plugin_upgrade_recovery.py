"""Controlled synthetic upgrade interruption and bounded same-run evidence."""
import json
import os
import re
import sys
from pathlib import Path

from plugin_upgrade import SOURCE

STAGES = ("RECOVERY_CORE", "RECOVERY_SEED", "RECOVERY_SWITCH", "DDL_INTERRUPT", "DATA_INTERRUPT", "RECOVERY_RESUME")
PHASES = ("seed", "ddl", "data", "recovered")
CHECKS = ("settingsVerified", "valuesVerified", "schemaVerified", "runtimeVerified")
KEYS = set(CHECKS + ("phase", "branch", "moodleBuild", "moodleRelease", "phpVersion",
                     "databaseVersion", "diskVersion", "dbVersion", "supportedRange", "recordIds",
                     "state", "newRecordVerified"))
BOUNDARIES = {"ddl": ("        // Preserve original values and IDs.", "QUALITY_RECOVERY_AFTER_DDL"),
              "data": ("        upgrade_plugin_savepoint(true, 2026120401, 'local', 'qualityupgrade');",
                       "QUALITY_RECOVERY_AFTER_DATA")}


def inject(source, boundary):
    needle, marker = BOUNDARIES[boundary]
    if source.count(needle) != 1 or any(m in source for _, m in BOUNDARIES.values()):
        raise ValueError("Unexpected fixture source")
    return source.replace(needle, f"        throw new RuntimeException('{marker}');\n" + needle, 1)


def inject_installed(boundary):
    root = Path(__file__).resolve().parents[1]
    if (os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("GITHUB_REPOSITORY") != "jontulloch/moodle-plugin-quality-framework"
            or Path(os.getenv("GITHUB_WORKSPACE", "")).resolve() != root):
        raise ValueError("Not the canonical synthetic CI workspace")
    source = root / "security/fixtures/plugin-upgrade/v2/local_qualityupgrade/db/upgrade.php"
    installed = root / "moodle/public/local/qualityupgrade/db/upgrade.php"
    if installed.resolve() != installed or source.resolve() != source or not installed.is_file():
        raise ValueError("Unexpected fixture path")
    original = source.read_bytes()
    if installed.read_bytes() != original:
        raise ValueError("Installed fixture is not byte-identical")
    installed.write_bytes(inject(original.decode("utf-8"), boundary).encode("utf-8"))


def valid(record, phase):
    return (isinstance(record, dict) and set(record) == KEYS and record["phase"] == phase
            and record["branch"] == 502 and record["moodleBuild"] == "2026042006.02"
            and record["moodleRelease"] == "5.2.6+ (Build: 20261215)"
            and isinstance(record["phpVersion"], str) and len(record["phpVersion"]) <= 100
            and re.fullmatch(r"8\.3\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", record["phpVersion"])
            and isinstance(record["databaseVersion"], str) and len(record["databaseVersion"]) <= 100
            and re.fullmatch(r"11\.4\.\d+(?:[-+][A-Za-z0-9.+~_-]+)?", record["databaseVersion"])
            and record["diskVersion"] == ("2026120400" if phase == "seed" else "2026120401")
            and record["dbVersion"] == ("2026120401" if phase == "recovered" else "2026120400")
            and record["state"] == {"seed": None, "ddl": "pending", "data": "migrated", "recovered": "migrated"}[phase]
            and record["supportedRange"] == [502, 502]
            and isinstance(record["recordIds"], dict) and set(record["recordIds"]) == {"alpha", "beta"}
            and all(type(i) is int and 0 < i < 2**63 for i in record["recordIds"].values())
            and len(set(record["recordIds"].values())) == 2
            and all(record[k] is True for k in CHECKS)
            and record["newRecordVerified"] is (phase == "recovered"))


def evidence(env, prior, records):
    checkpoints = {k: env.get(k) if env.get(k) in ("success", "failure", "skipped", "cancelled")
                   else "unknown" for k in STAGES}
    rev, run, attempt = (env.get(k, "") for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    provenance = bool(re.fullmatch(r"[a-f0-9]{40}", rev)
                      and re.fullmatch(r"[1-9][0-9]*", run)
                      and re.fullmatch(r"[1-9][0-9]*", attempt)
                      and env.get("SOURCE_REVISION") == env.get("ACTUAL_SOURCE") == SOURCE)
    prior_ok = (provenance and isinstance(prior, dict) and prior.get("schemaVersion") == 1
                and prior.get("scope") == "advisory-synthetic-plugin-install-parity"
                and prior.get("component") == "local_qualityupgrade" and prior.get("status") == "Pass"
                and prior.get("schemaEquivalent") is True and prior.get("selectedBehaviorEquivalent") is True
                and prior.get("testedRevision") == rev and prior.get("runId") == run
                and prior.get("runAttempt") == attempt
                and prior.get("sourceRevision") == prior.get("actualSourceRevision") == SOURCE)
    ready = (prior_ok and all(checkpoints[k] == "success" for k in STAGES[:3])
             and isinstance(records, dict) and set(records) == set(PHASES) and valid(records["seed"], "seed"))
    status, identities = "Untested", None
    if ready:
        if any(checkpoints[k] == "failure" for k in STAGES[3:]):
            status = "Fail"
        elif all(checkpoints[k] == "success" for k in STAGES[3:]) and all(valid(records[p], p) for p in PHASES):
            identities = all(records[p]["recordIds"] == records["seed"]["recordIds"] for p in PHASES)
            status = "Pass" if identities else "Fail"
    return {"schemaVersion": 1, "scope": "advisory-synthetic-plugin-recovery",
            "component": "local_qualityupgrade", "testedRevision": rev if re.fullmatch(r"[a-f0-9]{40}", rev) else "",
            "runId": run if re.fullmatch(r"[1-9][0-9]*", run) else "",
            "runAttempt": attempt if re.fullmatch(r"[1-9][0-9]*", attempt) else "",
            "sourceRevision": SOURCE, "actualSourceRevision": SOURCE if env.get("ACTUAL_SOURCE") == SOURCE else None,
            "status": status, "checkpoints": checkpoints, "priorParityVerified": bool(prior_ok),
            "originalIdentitiesPreserved": identities,
            "phases": {p: {k: records[p][k] for k in KEYS - {"recordIds"}}
                       for p in PHASES} if status == "Pass" else None,
            "realPluginRecovery": "Untested", "abruptTerminationRecovery": "Untested",
            "rollback": "Untested", "overallCompatibility": "Untested",
            "limitation": "Two controlled exceptions before one savepoint in a disposable MariaDB site; not kill/power loss, rollback or real plugin recovery."}


def read_record(path):
    try:
        if path.is_file() and path.stat().st_size <= 8192:
            return json.loads(path.read_bytes())
    except (OSError, ValueError):
        pass
    return None


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "inject":
        inject_installed(sys.argv[2])
        return 0
    if len(sys.argv) != 8 or sys.argv[1] != "evidence":
        raise ValueError("Invalid invocation")
    prior, *paths, output = map(Path, sys.argv[2:])
    result = evidence(os.environ, read_record(prior), {p: read_record(path) for p, path in zip(PHASES, paths)})
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = ["### Advisory interrupted plugin upgrade recovery", "",
             "Selected recovery result: **" + result["status"] + "**.",
             "Abrupt termination, rollback and real-plugin recovery remain Untested.", ""]
    lines.extend("- " + key + ": " + value for key, value in result["checkpoints"].items())
    if result["status"] == "Pass":
        lines.append("\nBoth expected interruptions observed before savepoint; unmodified upgrade resumed and preserved original records and setting.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
