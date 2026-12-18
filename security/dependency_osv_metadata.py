"""Plan selective OSV artifact retrieval from trusted public GitHub run metadata."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError
from dependency_osv_archive import ECOSYSTEMS, DOWNLOAD_BUDGETS, MAX_TOTAL_DOWNLOAD, MAX_AGE
from dependency_osv_snapshot import (REPOSITORY, CLOCK_TOLERANCE, MAX_MANIFEST_BYTES,
                                     artifact_name, validate_identity, ManifestError)
from dependency_packages import parse_json

REPOSITORY_ID = 1483418602
WORKFLOW_FILE = "central-osv-advisories.yml"
WORKFLOW_PATH = ".github/workflows/" + WORKFLOW_FILE
API = "https://api.github.com/repos/" + REPOSITORY
MANIFEST_NAME = "central-osv-snapshot-manifest"
EVIDENCE_NAME = "central-osv-evidence"
MAX_CANDIDATES = 5
MAX_ARTIFACTS = 100
MAX_METADATA_BYTES = 1_000_000
WRAPPER_ALLOWANCE = 65_536  # Artifact ZIP wrapper, separate from the inner OSV archive budget.
RUN_QUERY = "?branch=main&event=workflow_dispatch&status=success&per_page=5"
ARTIFACT_QUERY = "?per_page=100"


class PlanError(ValueError):
    """Fixed diagnostic; never retain raw API responses or credentials."""


def positive_id(value):
    return type(value) is int and 0 < value < 10**20


def utc_time(value):
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError()
        stamp = datetime.fromisoformat(value)
        if stamp.utcoffset() != timedelta(0):
            raise ValueError()
        return stamp
    except (ValueError, TypeError, OverflowError):
        raise PlanError("GitHub metadata timestamp invalid") from None


def fresh(value, now):
    stamp = utc_time(value)
    if not -CLOCK_TOLERANCE <= now - stamp <= MAX_AGE:
        raise PlanError("GitHub metadata timestamp stale or in the future")
    return stamp


def workflow_identity(workflow):
    if (not isinstance(workflow, dict) or not positive_id(workflow.get("id"))
            or workflow.get("path") != WORKFLOW_PATH or workflow.get("state") != "active"
            or workflow.get("url") != API + "/actions/workflows/" + str(workflow["id"])):
        raise PlanError("Expected active central workflow metadata unavailable")
    return workflow["id"]


def repository_matches(repository):
    return (isinstance(repository, dict) and type(repository.get("id")) is int
            and repository["id"] == REPOSITORY_ID and repository.get("full_name") == REPOSITORY)


def eligible_run(run, workflow_id, now):
    """Discard other branches/events/repositories, unsuccessful, stale or retried runs."""
    if (not isinstance(run, dict) or not positive_id(run.get("id"))
            or type(run.get("workflow_id")) is not int or run["workflow_id"] != workflow_id
            or run.get("path") not in (WORKFLOW_PATH, WORKFLOW_PATH + "@main")
            or not repository_matches(run.get("repository")) or not repository_matches(run.get("head_repository"))
            or run.get("head_branch") != "main" or run.get("event") != "workflow_dispatch"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or type(run.get("run_attempt")) is not int or run["run_attempt"] != 1
            or not isinstance(run.get("head_sha"), str) or not re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])):
        return None
    try:
        created = fresh(run.get("created_at"), now)
        started = fresh(run.get("run_started_at"), now)
        completed = fresh(run.get("updated_at"), now)
    except PlanError:
        return None
    if not created <= started <= completed:
        return None
    return {"producer": {"repository": REPOSITORY, "revision": run["head_sha"],
                         "runId": str(run["id"]), "runAttempt": str(run["run_attempt"])},
            "runId": run["id"], "started": started, "completed": completed}


def validate_artifact(row, name, limit, run, now):
    artifact_id = row.get("id")
    link = row.get("workflow_run")
    expected = run["producer"]
    if (not positive_id(artifact_id) or row.get("name") != name or row.get("expired") is not False
            or type(row.get("size_in_bytes")) is not int or not 0 < row["size_in_bytes"] <= limit
            or not isinstance(row.get("digest"), str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"])
            or not isinstance(link, dict) or type(link.get("id")) is not int or link["id"] != run["runId"]
            or type(link.get("repository_id")) is not int or link["repository_id"] != REPOSITORY_ID
            or type(link.get("head_repository_id")) is not int or link["head_repository_id"] != REPOSITORY_ID
            or link.get("head_branch") != "main" or link.get("head_sha") != expected["revision"]):
        raise PlanError("Central artifact metadata missing, mismatched, expired or over budget")
    url = API + "/actions/artifacts/" + str(artifact_id)
    if row.get("url") != url or row.get("archive_download_url") != url + "/zip":
        raise PlanError("Central artifact endpoint mismatch")
    created = fresh(row.get("created_at"), now)
    expires = utc_time(row.get("expires_at"))
    if (not run["started"] - CLOCK_TOLERANCE <= created <= run["completed"] + CLOCK_TOLERANCE
            or not now < expires <= created + MAX_AGE + CLOCK_TOLERANCE or expires <= created):
        raise PlanError("Central artifact timing or retention inconsistent")
    return {"artifactId": artifact_id, "name": name, "sizeBytes": row["size_in_bytes"],
            "artifactDigest": row["digest"], "createdAt": created.isoformat(),
            "expiresAt": expires.isoformat(), "downloadUrl": url + "/zip"}


def artifacts_for_run(metadata, run, now):
    if (not isinstance(metadata, dict) or type(metadata.get("total_count")) is not int
            or not isinstance(metadata.get("artifacts"), list) or metadata["total_count"] != len(metadata["artifacts"])
            or len(metadata["artifacts"]) > MAX_ARTIFACTS):
        raise PlanError("Central artifact listing incomplete or oversized")
    by_name = {}
    ids = set()
    for row in metadata["artifacts"]:
        if (not isinstance(row, dict) or not isinstance(row.get("name"), str) or row["name"] in by_name
                or not positive_id(row.get("id")) or row["id"] in ids):
            raise PlanError("Central artifact listing ambiguous")
        by_name[row["name"]] = row
        ids.add(row["id"])
    names = {MANIFEST_NAME, *(artifact_name(e, "live") for e in ECOSYSTEMS)}
    if set(by_name) == {EVIDENCE_NAME}:
        # Successful manual metadata-only run: no snapshot publication to consider.
        return None
    if not names.issubset(by_name):
        raise PlanError("Central snapshot publication incomplete")
    manifest = validate_artifact(by_name[MANIFEST_NAME], MANIFEST_NAME,
                                 MAX_MANIFEST_BYTES + WRAPPER_ALLOWANCE, run, now)
    archives = {}
    for ecosystem in ECOSYSTEMS:
        name = artifact_name(ecosystem, "live")
        archives[ecosystem] = validate_artifact(by_name[name], name,
                                                DOWNLOAD_BUDGETS[ecosystem] + WRAPPER_ALLOWANCE, run, now)
    if sum(a["sizeBytes"] for a in archives.values()) > MAX_TOTAL_DOWNLOAD + len(ECOSYSTEMS) * WRAPPER_ALLOWANCE:
        raise PlanError("Central archive wrapper total exceeds budget")
    return manifest, archives


def select_plan(workflow, runs, load_artifacts, required, now):
    """Use only metadata returned for the fixed central workflow and exact run IDs."""
    workflow_id = workflow_identity(workflow)
    if (not isinstance(required, (list, tuple)) or not required
            or not all(isinstance(e, str) and e in ECOSYSTEMS for e in required)
            or len(set(required)) != len(required)):
        raise PlanError("Required ecosystem selection invalid")
    if (not isinstance(runs, dict) or type(runs.get("total_count")) is not int
            or not isinstance(runs.get("workflow_runs"), list)
            or not len(runs["workflow_runs"]) <= runs["total_count"]
            or not 0 <= len(runs["workflow_runs"]) <= MAX_CANDIDATES
            or len(runs["workflow_runs"]) != min(runs["total_count"], MAX_CANDIDATES)):
        raise PlanError("Central workflow run listing incomplete or oversized")
    candidates = []
    ids = set()
    for row in runs["workflow_runs"]:
        if not isinstance(row, dict) or not positive_id(row.get("id")) or row["id"] in ids:
            raise PlanError("Central workflow run listing ambiguous")
        ids.add(row["id"])
        candidate = eligible_run(row, workflow_id, now)
        if candidate is not None:
            candidates.append(candidate)
    for candidate in sorted(candidates, key=lambda r: (r["started"], r["runId"]), reverse=True):
        artifacts = artifacts_for_run(load_artifacts(candidate["runId"]), candidate, now)
        if artifacts is None:
            continue
        manifest, archives = artifacts
        selected = [{"ecosystem": e, **archives[e]} for e in required]
        validate_identity(candidate["producer"])
        return {"producer": candidate["producer"], "workflowId": workflow_id,
                "runStartedAt": candidate["started"].isoformat(),
                "runCompletedAt": candidate["completed"].isoformat(), "publicationComplete": True,
                "manifestArtifact": manifest, "requiredEcosystems": list(required), "selectedArchives": selected,
                "plannedArtifactBytes": manifest["sizeBytes"] + sum(a["sizeBytes"] for a in selected)}
    raise PlanError("No eligible complete snapshot in the bounded recent run list")


def get_metadata(endpoint, root):
    """Fixed, public metadata API calls only; no inherited credentials or redirects."""
    allowed = (endpoint == "/actions/workflows/" + WORKFLOW_FILE
               or re.fullmatch(r"/actions/workflows/[1-9][0-9]{0,19}/runs", endpoint.removesuffix(RUN_QUERY))
               and endpoint.endswith(RUN_QUERY)
               or re.fullmatch(r"/actions/runs/[1-9][0-9]{0,19}", endpoint)
               or re.fullmatch(r"/actions/runs/[1-9][0-9]{0,19}/artifacts", endpoint.removesuffix(ARTIFACT_QUERY))
               and endpoint.endswith(ARTIFACT_QUERY))
    if not allowed:
        raise PlanError("Unsupported GitHub metadata endpoint")
    try:
        raw, _, code, _ = capture(
            ["curl", "--disable", "--fail", "--silent", "--proto", "=https",
             "--connect-timeout", "5", "--max-time", "12", "--max-filesize", str(MAX_METADATA_BYTES),
             "--header", "Accept: application/vnd.github+json",
             "--header", "X-GitHub-Api-Version: 2026-03-10",
             "--user-agent", "moodle-plugin-quality-framework-snapshot-metadata",
             "--write-out", "\\n%{http_code}", API + endpoint],
            cwd=root, env={"PATH": os.defpath, "HOME": str(root)}, timeout=15)
    except (OSError, subprocess.SubprocessError, CaptureLimitError):
        raise PlanError("Public GitHub metadata request unavailable") from None
    body, separator, status = raw.rpartition(b"\n")
    if code != 0 or not separator or status != b"200" or len(body) > MAX_METADATA_BYTES:
        if separator and status in (b"403", b"404", b"429", b"500", b"502", b"503", b"504"):
            raise PlanError("Public GitHub metadata request failed (HTTP " + status.decode("ascii") + ")")
        raise PlanError("Public GitHub metadata request unsuccessful")
    try:
        return parse_json(body.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise PlanError("Public GitHub metadata JSON invalid") from None


def public_plan(required, now):
    with tempfile.TemporaryDirectory(prefix="osv-github-metadata-") as directory:
        root = Path(directory)
        workflow = get_metadata("/actions/workflows/" + WORKFLOW_FILE, root)
        workflow_id = workflow_identity(workflow)
        runs = get_metadata("/actions/workflows/" + str(workflow_id) + "/runs" + RUN_QUERY, root)
        return select_plan(workflow, runs,
                           lambda run_id: get_metadata("/actions/runs/" + str(run_id) + "/artifacts" + ARTIFACT_QUERY, root),
                           required, now)



def public_approved_plan(required, expected_run, now):
    """Exact public run lookup for an explicitly approved, still-fresh live pilot.

    No run history search or fallback. The same central identity, freshness,
    complete publication, artifact and selection checks as public_plan apply.
    """
    if not isinstance(expected_run, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", expected_run):
        raise PlanError("Explicit approved producer run ID invalid")
    with tempfile.TemporaryDirectory(prefix="osv-github-approved-metadata-") as directory:
        root = Path(directory)
        workflow = get_metadata("/actions/workflows/" + WORKFLOW_FILE, root)
        workflow_id = workflow_identity(workflow)
        run = get_metadata("/actions/runs/" + expected_run, root)
        if (not isinstance(run, dict) or not positive_id(run.get("id"))
                or str(run["id"]) != expected_run
                or eligible_run(run, workflow_id, now) is None):
            raise PlanError("Explicit approved producer run not eligible")
        return select_plan(workflow, {"total_count": 1, "workflow_runs": [run]},
                           lambda run_id: get_metadata("/actions/runs/" + str(run_id) + "/artifacts" + ARTIFACT_QUERY, root),
                           required, now)


def fixture_metadata(now):
    """Synthetic API-shaped records; none identify actual central snapshot artifacts."""
    workflow = {"id": 42, "path": WORKFLOW_PATH, "state": "active", "url": API + "/actions/workflows/42"}
    repo = {"id": REPOSITORY_ID, "full_name": REPOSITORY}
    def run(run_id, minutes):
        stamp = (now - timedelta(minutes=minutes)).isoformat()
        return {"id": run_id, "workflow_id": 42, "path": WORKFLOW_PATH,
                "repository": repo, "head_repository": repo, "head_branch": "main", "event": "workflow_dispatch",
                "status": "completed", "conclusion": "success", "run_attempt": 1, "head_sha": "a" * 40,
                "created_at": stamp, "run_started_at": stamp,
                "updated_at": (now - timedelta(minutes=minutes - 1)).isoformat()}
    complete = run(101, 20)
    metadata_only = run(102, 10)
    rerun = dict(run(103, 8), run_attempt=2)
    fork = dict(run(104, 6), head_repository={"id": 99, "full_name": "other/fork"})
    failed = dict(run(105, 4), conclusion="failure")
    def artifact(artifact_id, name, size, selected_run):
        url = API + "/actions/artifacts/" + str(artifact_id)
        created = utc_time(selected_run["run_started_at"])
        return {"id": artifact_id, "name": name, "size_in_bytes": size,
                "url": url, "archive_download_url": url + "/zip",
                "expired": False, "created_at": created.isoformat(),
                "expires_at": (created + MAX_AGE).isoformat(), "digest": "sha256:" + "b" * 64,
                "workflow_run": {"id": selected_run["id"], "repository_id": REPOSITORY_ID,
                                 "head_repository_id": REPOSITORY_ID, "head_branch": "main",
                                 "head_sha": selected_run["head_sha"]}}
    rows = [artifact(201, MANIFEST_NAME, 1024, complete)]
    rows.extend(artifact(i + 202, artifact_name(e, "live"), 1000 * (i + 1), complete)
                for i, e in enumerate(ECOSYSTEMS))
    return workflow, {"total_count": 5, "workflow_runs": [failed, fork, rerun, metadata_only, complete]}, {
        102: {"total_count": 1, "artifacts": [artifact(205, EVIDENCE_NAME, 800, metadata_only)]},
        101: {"total_count": len(rows), "artifacts": rows}}


def fixture_pilot(now):
    workflow, runs, artifacts = fixture_metadata(now)
    visited = []
    def load(run_id):
        visited.append(run_id)
        return artifacts[run_id]
    plan = select_plan(workflow, runs, load, ["Packagist"], now)
    if visited != [102, 101] or plan["producer"]["runId"] != "101" or len(plan["selectedArchives"]) != 1:
        raise PlanError("Synthetic central selection did not select the intended run and ecosystem")
    return {"plan": plan, "syntheticCandidateRunIds": visited}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "resolve"), default="fixture")
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    args = parser.parse_args()
    if args.mode == "resolve" and not args.ecosystem:
        parser.error("resolve requires at least one explicitly selected ecosystem")
    evidence = {"schemaVersion": 2, "status": "Review required", "syntheticOnly": args.mode == "fixture",
                "metadataSource": "synthetic" if args.mode == "fixture" else "public-github-rest",
                "scope": "Metadata selection only; no advisory or artifact download",
                "artifactBodiesDownloaded": False, "manifestVerified": False, "readyForScanning": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        now = datetime.now(timezone.utc)
        if args.mode == "fixture":
            evidence.update(fixture_pilot(now))
        else:
            evidence["plan"] = public_plan(args.ecosystem, now)
        evidence["status"] = "Pass"
    except (PlanError, ManifestError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        evidence["reason"] = "Central metadata selection unavailable or inconsistent"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Central OSV metadata selection:", evidence["status"])
    if "reason" in evidence:
        print("Selection diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
