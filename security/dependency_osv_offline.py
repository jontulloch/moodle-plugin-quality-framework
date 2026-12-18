"""OSV-Scanner offline pilot: synthetic advisory ZIPs and fixed package records only."""
import argparse
import json
import os
import re
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT
from dependency_osv_archive import inspect_archive
from dependency_osv_controls import DIGEST, RELEASE, SIZE, verify_binary, EvidenceError
from dependency_packages import parse_json
from dependency_network_isolation import verify_network_isolation, IsolationError

SPECS = (
    ("npm", "pqc-synthetic-offline-control", "PQC-TEST-NPM"),
    ("Packagist", "pqc/synthetic-offline-control", "PQC-TEST-PACKAGIST"),
    ("PyPI", "pqc-synthetic-offline-control", "PQC-TEST-PYPI"),
)
VERSIONS = ("1.0.0", "1.0.1")
FIXTURE_LIMIT = 4096


def selected_specs(required=None):
    if required is None:
        return SPECS
    by_ecosystem = {e: (e, n, a) for e, n, a in SPECS}
    if (not isinstance(required, (list, tuple)) or not required
            or not all(isinstance(e, str) and e in by_ecosystem for e in required)
            or len(set(required)) != len(required)):
        raise EvidenceError("Unsupported synthetic ecosystem selection")
    return tuple(by_ecosystem[e] for e in required)


def fixture(index, required=None):
    if type(index) is not int or index not in (0, 1):
        raise EvidenceError("Unsupported synthetic control set")
    return {"results": [{"packages": [
        {"package": {"ecosystem": ecosystem, "name": name, "version": VERSIONS[index]}}
        for ecosystem, name, _ in selected_specs(required)]}]}


NEGATIVE_CASES = {"missing": "missing", "corrupted": "invalid", "incomplete": "mismatch"}
SNAPSHOT_MESSAGES = {
    "manifest": "Synthetic advisory snapshot manifest unavailable or inconsistent",
    "missing": "Required synthetic advisory archive missing",
    "invalid": "Required synthetic advisory archive invalid or unreadable",
    "mismatch": "Synthetic advisory archive differs from verified snapshot",
}


class SnapshotError(EvidenceError):
    """Fail closed without exposing raw archive content or local paths."""

    def __init__(self, issue, ecosystem=None, phase="before"):
        self.issue = issue
        self.ecosystem = ecosystem
        self.phase = phase
        super().__init__(SNAPSHOT_MESSAGES[issue])


def write_advisory_archive(path, ecosystem, name, advisory):
    data = {
        "schema_version": "1.6.0", "id": advisory,
        "modified": "2026-01-01T00:00:00Z",
        "summary": "Synthetic test advisory; not a real vulnerability",
        "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                      "versions": [VERSIONS[0]]}],
    }
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo(advisory + ".json", date_time=(2026, 1, 1, 0, 0, 0))
        archive.writestr(info, json.dumps(data, sort_keys=True),
                         compress_type=zipfile.ZIP_DEFLATED)


def archive_path(root, ecosystem):
    return root / "osv-scalibr" / ecosystem / "all.zip"


def create_archives(root):
    """Populate the pinned scanner's local database layout, without any downloads."""
    rows = []
    for ecosystem, name, advisory in SPECS:
        path = archive_path(root, ecosystem)
        path.parent.mkdir(parents=True)
        write_advisory_archive(path, ecosystem, name, advisory)
        rows.append({"ecosystem": ecosystem, **inspect_archive(path, FIXTURE_LIMIT)})
    return rows


def verify_snapshot(root, expected):
    """Check all required archives against the original in-memory fixture manifest."""
    ecosystems = {e for e, _, _ in SPECS}
    fields = {"ecosystem", "sha256", "archiveBytes", "expandedBytes", "advisoryCount"}
    if not isinstance(expected, list) or len(expected) != len(ecosystems):
        raise SnapshotError("manifest")
    by_ecosystem = {}
    for row in expected:
        if (not isinstance(row, dict) or set(row) != fields
                or not isinstance(row.get("ecosystem"), str) or row["ecosystem"] not in ecosystems
                or row["ecosystem"] in by_ecosystem
                or not isinstance(row["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
                or any(type(row[k]) is not int or not 0 < row[k] <= FIXTURE_LIMIT
                       for k in ("archiveBytes", "expandedBytes"))
                or type(row["advisoryCount"]) is not int or row["advisoryCount"] != 1):
            raise SnapshotError("manifest")
        by_ecosystem[row["ecosystem"]] = row
    for ecosystem, _, _ in SPECS:
        path = archive_path(root, ecosystem)
        try:
            for directory in (root, root / "osv-scalibr", path.parent):
                if directory.is_symlink():
                    raise SnapshotError("invalid", ecosystem)
                if not directory.exists():
                    raise SnapshotError("missing", ecosystem)
                if not directory.is_dir():
                    raise SnapshotError("invalid", ecosystem)
            if path.is_symlink():
                raise SnapshotError("invalid", ecosystem)
            if not path.exists():
                raise SnapshotError("missing", ecosystem)
            actual = {"ecosystem": ecosystem, **inspect_archive(path, FIXTURE_LIMIT)}
        except SnapshotError:
            raise
        except FileNotFoundError:
            raise SnapshotError("missing", ecosystem) from None
        except (OSError, ValueError, TypeError, RuntimeError, RecursionError, zipfile.BadZipFile):
            raise SnapshotError("invalid", ecosystem) from None
        if actual != by_ecosystem[ecosystem]:
            raise SnapshotError("mismatch", ecosystem)


def evaluate(raw, code, index, required=None):
    """Require exact package coverage and only the expected synthetic advisory IDs."""
    if type(index) is not int or index not in (0, 1) or code not in (0, 1) or len(raw) > MAX_STDOUT:
        raise EvidenceError("Unsupported offline scanner result")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("Malformed offline scanner JSON") from None
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or not results:
        raise EvidenceError("Missing offline scanner results")
    expected = {(e, n, VERSIONS[index]): advisory for e, n, advisory in selected_specs(required)}
    observed = {}
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise EvidenceError("Missing offline package evidence")
        for row in result["packages"]:
            if not isinstance(row, dict) or not isinstance(row.get("package"), dict):
                raise EvidenceError("Malformed offline package evidence")
            package = row["package"]
            key = tuple(package.get(k) for k in ("ecosystem", "name", "version"))
            if not all(isinstance(k, str) for k in key) or key not in expected or key in observed:
                raise EvidenceError("Unexpected or duplicate offline package evidence")
            vulns = row.get("vulnerabilities", [])
            if not isinstance(vulns, list):
                raise EvidenceError("Malformed offline advisory collection")
            ids = []
            for vuln in vulns:
                if (not isinstance(vuln, dict) or vuln.get("id") != expected[key]
                        or vuln.get("withdrawn")):
                    raise EvidenceError("Unexpected offline advisory identity")
                ids.append(vuln["id"])
            if len(ids) > 1:
                raise EvidenceError("Duplicate offline advisory")
            observed[key] = bool(ids)
    if set(observed) != set(expected) or code != int(any(observed.values())):
        raise EvidenceError("Incomplete offline coverage or inconsistent scanner exit")
    return [{"ecosystem": e, "package": n, "version": v, "advisoryId": expected[(e, n, v)],
             "expectedDetected": index == 0, "detected": observed[(e, n, v)],
             "status": "Pass" if observed[(e, n, v)] == (index == 0) else "Fail"}
            for e, n, v in expected]


def run_set(binary, db_root, index, required=None):
    with tempfile.TemporaryDirectory(prefix="osv-synthetic-set-") as directory:
        root = Path(directory)
        source = root / "osv-scanner.json"
        source.write_text(json.dumps(fixture(index, required)), encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CACHE_HOME": str(root / "cache"),
               "TMPDIR": directory}
        raw, _, code, metrics = capture(
            [str(binary), "scan", "source", "--offline", "--local-db-path", str(db_root),
             "--no-resolve", "--no-call-analysis=all", "--all-packages", "--format=json",
             "--config", str(config), "--lockfile", "osv-scanner:" + str(source)],
            cwd=root, env=env, timeout=20)
        return {"set": "affected" if index == 0 else "unaffected",
                "exitCode": code, "controls": evaluate(raw, code, index, required), **metrics}


def run_guarded_set(binary, db_root, index, expected):
    """Never consume or return scanner results for an invalid fixture snapshot."""
    verify_snapshot(db_root, expected)
    result = run_set(binary, db_root, index)
    try:
        verify_snapshot(db_root, expected)
    except SnapshotError as error:
        raise SnapshotError(error.issue, error.ecosystem, phase="after") from None
    return result


def run_negative_control(ecosystem, case):
    """Exercise the production guard on a separate damaged synthetic snapshot."""
    specs = {e: (n, advisory) for e, n, advisory in SPECS}
    if ecosystem not in specs or case not in NEGATIVE_CASES:
        raise EvidenceError("Unsupported negative snapshot control")
    with tempfile.TemporaryDirectory(prefix="osv-negative-db-") as directory:
        root = Path(directory)
        expected = create_archives(root)
        verify_snapshot(root, expected)
        path = archive_path(root, ecosystem)
        if case == "missing":
            path.unlink()
        elif case == "corrupted":
            path.write_bytes(path.read_bytes()[:8])
        else:
            # A structurally valid ZIP of the same advisory count, but the target is absent.
            name, advisory = specs[ecosystem]
            write_advisory_archive(path, ecosystem, name + "-other", advisory + "-OTHER")
            if inspect_archive(path, FIXTURE_LIMIT)["advisoryCount"] != 1:
                raise EvidenceError("Incomplete snapshot control was not structurally valid")
        row = {"ecosystem": ecosystem, "case": case, "expectedIssue": NEGATIVE_CASES[case],
               "expectedAssessment": "Review required", "preflightRejected": False,
               "assessment": "Unavailable", "status": "Fail"}
        try:
            # A nonexistent scanner ensures a guard bypass cannot yield an apparent Pass.
            run_guarded_set(root / "must-not-launch", root, 1, expected)
        except SnapshotError as error:
            row.update({"observedIssue": error.issue, "assessment": "Review required",
                        "preflightRejected": error.phase == "before"})
            if error.phase == "before" and error.issue == row["expectedIssue"] and error.ecosystem == ecosystem:
                row["status"] = "Pass"
        except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
            row["observedIssue"] = "unexpected-failure"
        else:
            row["observedIssue"] = "unexpected-acceptance"
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--parent-network-namespace", required=True,
                        help="Network namespace identity captured before isolation")
    args = parser.parse_args()
    evidence = {"schemaVersion": 4, "status": "Review required",
                "scope": "Synthetic local advisory matching only; no project assessment",
                "mode": "offline", "syntheticOnly": True, "networkIsolationVerified": False,
                "networkIsolationMode": "linux-network-namespace", "isolationChecks": {},
                "routeVerification": "all-kernel-route-tables",
                "liveDatabaseVerified": False, "scannerVersion": RELEASE, "scannerSha256": DIGEST,
                "scannerBytes": SIZE, "digestVerified": False, "archivesUnchanged": False,
                "snapshotVerified": False, "negativeControls": [],
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "archives": [], "sets": []}
    try:
        evidence["isolationPhase"] = "before"
        evidence["isolationChecks"]["before"] = verify_network_isolation(args.parent_network_namespace)
        evidence.pop("isolationPhase")
        verify_binary(args.binary)
        evidence["digestVerified"] = True
        for ecosystem, _, _ in SPECS:
            for case in NEGATIVE_CASES:
                evidence["activeNegativeControl"] = {"ecosystem": ecosystem, "case": case}
                negative = run_negative_control(ecosystem, case)
                evidence["negativeControls"].append(negative)
                if negative["status"] != "Pass":
                    raise EvidenceError("Synthetic database negative control did not reject before scanning")
        evidence.pop("activeNegativeControl")
        with tempfile.TemporaryDirectory(prefix="osv-synthetic-db-") as directory:
            root = Path(directory)
            evidence["archives"] = create_archives(root)
            for index in (0, 1):
                evidence["activeSet"] = index
                evidence["sets"].append(run_guarded_set(args.binary.resolve(), root, index,
                                                        evidence["archives"]))
            evidence.pop("activeSet", None)
            evidence["archivesUnchanged"] = True
            evidence["snapshotVerified"] = True
        evidence["isolationPhase"] = "after"
        evidence["isolationChecks"]["after"] = verify_network_isolation(args.parent_network_namespace)
        evidence.pop("isolationPhase")
        evidence["networkIsolationVerified"] = True
        controls = [c for s in evidence["sets"] for c in s["controls"]]
        negative_controls = evidence["negativeControls"]
        evidence["status"] = "Pass" if (len(controls) == 6 and all(c["status"] == "Pass" for c in controls)
                                       and len(negative_controls) == len(SPECS) * len(NEGATIVE_CASES)
                                       and all(c["status"] == "Pass" for c in negative_controls)) else "Fail"
    except SnapshotError as error:
        evidence["reason"] = str(error)
        evidence["snapshotIssue"] = error.issue
        evidence["snapshotEcosystem"] = error.ecosystem
        evidence["snapshotPhase"] = error.phase
    except (EvidenceError, CaptureLimitError, IsolationError) as error:
        evidence["reason"] = str(error)
    except subprocess.TimeoutExpired:
        evidence["reason"] = "Offline scanner command timed out"
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError, zipfile.BadZipFile,
            subprocess.SubprocessError):
        evidence["reason"] = "Offline scanner or fixture evidence unavailable or inconsistent"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Synthetic isolated offline OSV-Scanner controls:", evidence["status"])
    print("OS-level network isolation verified:", evidence["networkIsolationVerified"])
    print("Synthetic database rejection controls:",
          sum(c["status"] == "Pass" for c in evidence["negativeControls"]),
          "/", len(SPECS) * len(NEGATIVE_CASES))
    if "reason" in evidence:
        print("Offline scanner diagnostic:", evidence.get("activeNegativeControl", evidence.get("activeSet", evidence.get("isolationPhase", "setup"))),
              "-", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
