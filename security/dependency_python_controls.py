"""Fixed public PyPI advisory API baseline; no installation or project inputs."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from dependency_packages import parse_json
from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT

VERSIONS = ("2.31.0", "2.32.0")
TARGET = "GHSA-9wx4-h78v-vm56"
ALIASES = {TARGET, "CVE-2024-35195"}
ENDPOINT = "https://api.osv.dev/v1/query"


class EvidenceError(ValueError):
    """Fixed diagnostic only."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def query(version):
    if version not in VERSIONS:
        raise EvidenceError("Unsupported public control")
    payload = json.dumps({"package": {"name": "requests", "ecosystem": "PyPI"},
                          "version": version}).encode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(ENDPOINT, data=payload,
                                 headers={"Content-Type": "application/json",
                                          "Accept": "application/json"}, method="POST")
    with opener.open(req, timeout=15) as response:
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise EvidenceError("Unexpected advisory response")
        raw = response.read(MAX_STDOUT + 1)
    if len(raw) > MAX_STDOUT:
        raise EvidenceError("Advisory response exceeds limit")
    return raw


def evaluate(raw, code, version):
    if version not in VERSIONS or code != 0 or len(raw) > MAX_STDOUT:
        raise EvidenceError("Advisory query unavailable or unsupported")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("Malformed advisory JSON") from None
    # Do not mistake truncated/paginated responses for complete coverage.
    if set(data) - {"vulns", "next_page_token"} or data.get("next_page_token"):
        raise EvidenceError("Unexpected or incomplete advisory response")
    rows = data.get("vulns", [])
    if not isinstance(rows, list) or len(rows) > 200:
        raise EvidenceError("Unexpected advisory collection")
    found = False
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"] or row["id"] in seen:
            raise EvidenceError("Missing or duplicate advisory identifier")
        seen.add(row["id"])
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise EvidenceError("Invalid advisory aliases")
        if not row.get("withdrawn") and ALIASES.intersection([row["id"], *aliases]):
            found = True
    return {"version": version, "targetDetected": found, "otherFindingsPossible": True,
            "status": "Pass" if found == (version == VERSIONS[0]) else "Fail"}


def run_control(version):
    if version not in VERSIONS:
        raise EvidenceError("Unsupported public control")
    with tempfile.TemporaryDirectory(prefix="python-advisory-control-") as directory:
        env = {"PATH": os.defpath, "HOME": directory}
        raw, _, code, metrics = capture([sys.executable, "-E", "-s", str(Path(__file__).resolve()),
                                         "--query", version], cwd=directory, env=env, timeout=30)
    return {**evaluate(raw, code, version), **metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--query", choices=VERSIONS)
    args = parser.parse_args()
    if args.query:
        try:
            sys.stdout.buffer.write(query(args.query))
            return 0
        except (OSError, ValueError, TimeoutError):
            print("Public advisory request unsuccessful", file=sys.stderr)
            return 1
    if args.output is None:
        parser.error("output required")
    result = {"schemaVersion": 2, "status": "Review required", "target": TARGET,
              "scope": "Fixed public Python OSV API controls only; no project assessment",
              "pythonVersion": ".".join(map(str, sys.version_info[:3])),
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "controls": []}
    try:
        for version in VERSIONS:
            result["activeControl"] = version
            result["controls"].append(run_control(version))
        result.pop("activeControl", None)
        result["status"] = "Pass" if all(c["status"] == "Pass" for c in result["controls"]) else "Fail"
    except (EvidenceError, CaptureLimitError) as error:
        result["reason"] = str(error)
    except subprocess.TimeoutExpired:
        result["reason"] = "Python advisory command timed out"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        result["reason"] = "Python advisory control unavailable"
    result["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Public Python OSV API controls:", result["status"])
    if "reason" in result:
        print("Python control diagnostic:", result.get("activeControl", "setup"), "-", result["reason"])
    return 0 if result["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
