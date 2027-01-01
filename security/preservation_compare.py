"""Compare private, bounded observations for an unchanged-schema upgrade route.

Only compares supplied observations: does not verify execution, source or isolation.
"""
import json
import re
import sys

from upgrade_route_preflight import assess, CORE, matches, read_input

RUN = re.compile(r"[a-f0-9]{32}")
DIGEST = re.compile(r"[a-f0-9]{64}")
PHP = re.compile(r"8\.3\.[0-9]{1,3}")
DB = re.compile(r"11\.4\.[0-9]{1,3}(?:-MariaDB)?")
GROUPS = ("pluginRecords", "relatedCoreRecords", "settings", "schema")
PHASES = ("baseline", "upgraded", "repeated")
KEYS = {"phase", "run", "revision", "installedVersion", "environment", "groups", "operationsVerified"}
ENV_KEYS = {"coreRevision", "coreBuild", "phpVersion", "databaseVersion"}


def observation_valid(value, phase, run, revision):
    if (not isinstance(value, dict) or set(value) != KEYS
            or value["phase"] != phase or value["run"] != run
            or value["revision"] != revision["revision"]
            or value["installedVersion"] != revision["version"]
            or type(value["operationsVerified"]) is not bool):
        return False
    env = value["environment"]
    if (not isinstance(env, dict) or set(env) != ENV_KEYS
            or env["coreRevision"] != CORE["revision"] or env["coreBuild"] != CORE["build"]
            or not matches(PHP, env["phpVersion"]) or not matches(DB, env["databaseVersion"])):
        return False
    groups = value["groups"]
    return (isinstance(groups, dict) and set(groups) == set(GROUPS)
            and all(isinstance(g, dict) and set(g) == {"count", "fingerprint"}
                    and type(g["count"]) is int and 1 <= g["count"] <= 5000
                    and matches(DIGEST, g["fingerprint"]) for g in groups.values()))


def compare(data):
    result = {"schemaVersion": 1, "scope": "advisory-preservation-comparison",
              "comparisonStatus": "Untested", "reason": "invalid-or-incomplete-input",
              "preservation": None, "selectedOperations": None,
              "sourceAuthenticity": "Untested", "isolationVerified": "Untested",
              "runtimeUpgrade": "Untested", "schemaMigration": "Untested",
              "overallCompatibility": "Untested"}
    if (not isinstance(data, dict) or set(data) != {"route", "run", "observations"}
            or not matches(RUN, data["run"])):
        return result
    route = assess(data["route"])
    if (route["preflight"] != "Partial"
            or route["fileSignals"] != {"installXml": "unchanged", "upgradePhp": "unchanged"}):
        result["reason"] = "not-reviewed-unchanged-schema-candidate"
        return result
    observations = data["observations"]
    if not isinstance(observations, dict) or set(observations) != set(PHASES):
        return result
    for phase in PHASES:
        revision = route["route"]["source" if phase == "baseline" else "target"]
        if not observation_valid(observations[phase], phase, data["run"], revision):
            result["reason"] = "missing-invalid-or-mismatched-observation"
            return result
    before, after, repeat = (observations[phase] for phase in PHASES)
    if not before["operationsVerified"]:
        result["reason"] = "baseline-not-verified"
        return result
    if not before["environment"] == after["environment"] == repeat["environment"]:
        result["reason"] = "environment-changed"
        return result
    result["preservation"] = {
        group: {"upgrade": before["groups"][group] == after["groups"][group],
                "repeat": after["groups"][group] == repeat["groups"][group]}
        for group in GROUPS}
    result["selectedOperations"] = {"baseline": True, "upgraded": after["operationsVerified"],
                                   "repeated": repeat["operationsVerified"]}
    equal = all(all(group.values()) for group in result["preservation"].values())
    operations = all(result["selectedOperations"].values())
    result["comparisonStatus"] = "Pass" if equal and operations else "Fail"
    result["reason"] = "selected-observations-match" if equal and operations else "selected-observations-differ"
    return result


def main():
    result = compare(read_input(sys.stdin.buffer))
    print(json.dumps(result, sort_keys=True, indent=2))
    return {"Pass": 0, "Fail": 1, "Untested": 2}[result["comparisonStatus"]]


if __name__ == "__main__":
    sys.exit(main())
