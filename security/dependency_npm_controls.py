"""Fixed public npm advisory controls only; never consume project dependency files."""
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from dependency_packages import parse_json

VERSIONS = ("4.17.20", "4.17.21")
ADVISORY = "GHSA-35jh-r3h4-6jhm"
REGISTRY = "https://registry.npmjs.org/"
MAX_OUTPUT = 1_000_000


class ControlEvidenceError(ValueError):
    """Fixed diagnostic messages only; never expose raw service output."""


def evaluate(raw, code, version):
    """Check the target advisory, not absence of all advisories."""
    if version not in VERSIONS or code not in (0, 1) or len(raw) > MAX_OUTPUT:
        raise ControlEvidenceError("Unsupported audit result")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise ControlEvidenceError("Malformed audit JSON") from None
    if data.get("error") or data.get("auditReportVersion") != 2:
        raise ControlEvidenceError("Audit response unavailable or unsupported")
    vulns = data.get("vulnerabilities")
    meta = data.get("metadata")
    if not isinstance(vulns, dict) or not isinstance(meta, dict):
        raise ControlEvidenceError("Missing audit coverage")
    totals = meta.get("vulnerabilities")
    deps = meta.get("dependencies")
    if (not isinstance(totals, dict) or type(totals.get("total")) is not int
            or totals["total"] != len(vulns)):
        raise ControlEvidenceError("Inconsistent vulnerability totals")
    if not isinstance(deps, dict) or type(deps.get("prod")) is not int or deps["prod"] < 1:
        raise ControlEvidenceError("Missing production dependency coverage")
    if code != int(bool(vulns)):
        raise ControlEvidenceError("Inconsistent audit exit status")
    if set(vulns) - {"lodash"}:
        raise ControlEvidenceError("Unexpected package in audit response")
    found = False
    if "lodash" in vulns:
        item = vulns["lodash"]
        if (not isinstance(item, dict) or item.get("name") != "lodash"
                or item.get("isDirect") is not True or item.get("nodes") != ["node_modules/lodash"]
                or not isinstance(item.get("via"), list) or not item["via"]):
            raise ControlEvidenceError("Unexpected package evidence")
        for advisory in item["via"]:
            if not isinstance(advisory, dict) or advisory.get("name") != "lodash":
                raise ControlEvidenceError("Unexpected advisory shape")
            if advisory.get("url") == "https://github.com/advisories/" + ADVISORY:
                found = True
    return {"version": version, "targetDetected": found, "otherFindingsPossible": True,
            "status": "Pass" if found == (version == VERSIONS[0]) else "Fail"}


def run_control(npm, version):
    if version not in VERSIONS:
        raise ValueError("Unsupported public control")
    with tempfile.TemporaryDirectory(prefix="npm-advisory-control-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir(mode=0o700)
        work = root / "input"
        work.mkdir(mode=0o700)
        user_config = root / "user.npmrc"
        global_config = root / "global.npmrc"
        user_config.touch()
        global_config.touch()
        manifest = {"name": "public-advisory-control", "version": "1.0.0",
                    "private": True, "dependencies": {"lodash": version}}
        lock = {"name": manifest["name"], "version": "1.0.0", "lockfileVersion": 3,
                "requires": True, "packages": {"": {"name": manifest["name"], "version": "1.0.0",
                "dependencies": manifest["dependencies"]}, "node_modules/lodash": {"version": version}}}
        for filename, content in (("package.json", manifest), ("package-lock.json", lock)):
            (work / filename).write_text(json.dumps(content), encoding="utf-8")
        env = {"PATH": str(Path(npm).parent) + ":" + os.defpath, "HOME": str(home),
               "CI": "true", "NPM_CONFIG_USERCONFIG": str(user_config),
               "NPM_CONFIG_GLOBALCONFIG": str(global_config), "NPM_CONFIG_CACHE": str(root / "cache")}
        args = [npm, "audit", "--json", "--audit-level=low", "--ignore-scripts",
                "--registry=" + REGISTRY, "--fetch-retries=0", "--fetch-timeout=20000",
                "--no-update-notifier"]
        # Capture only bounded evidence; raw registry response remains temporary.
        with (root / "response").open("wb") as output, (root / "diagnostic").open("wb") as diagnostic:
            run = subprocess.run(args, cwd=work, env=env, stdout=output, stderr=diagnostic,
                                 timeout=45, check=False)
        with (root / "response").open("rb") as output:
            raw = output.read(MAX_OUTPUT + 1)
        if not raw.strip():
            with (root / "diagnostic").open("rb") as diagnostic:
                stderr = diagnostic.read(65536).lower()
            if b"double-loading config" in stderr:
                raise ControlEvidenceError("npm configuration loaded twice")
            raise ControlEvidenceError("npm returned no JSON output")
        return evaluate(raw, run.returncode, version)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = {"schemaVersion": 1, "status": "Review required", "target": ADVISORY,
              "scope": "Fixed public npm controls only; no project assessment",
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "controls": []}
    try:
        npm = shutil.which("npm")
        if not npm:
            raise ValueError("npm unavailable")
        version = subprocess.check_output([npm, "--version"], timeout=10, text=True).strip()
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("Unexpected tool version")
        result["npmVersion"] = version
        for control in VERSIONS:
            result["activeControl"] = control
            result["controls"].append(run_control(npm, control))
        result.pop("activeControl", None)
        result["status"] = "Pass" if all(c["status"] == "Pass" for c in result["controls"]) else "Fail"
    except ControlEvidenceError as error:
        result["reason"] = str(error)
    except subprocess.TimeoutExpired:
        result["reason"] = "Public control command timed out"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        result["reason"] = "Public control audit unavailable or evidence inconsistent"
    result["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Public npm advisory controls:", result["status"])
    if "reason" in result:
        print("Control diagnostic:", result.get("activeControl", "tool setup"), "-", result["reason"])
    return 0 if result["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
