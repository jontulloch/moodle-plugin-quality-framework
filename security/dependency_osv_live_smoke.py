"""Manually approved, same-repository live Packagist transfer/staging smoke test; never scan."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_osv_archive import DOWNLOAD_BUDGETS
from dependency_osv_metadata import (REPOSITORY, REPOSITORY_ID, WRAPPER_ALLOWANCE, PlanError, public_plan)
from dependency_osv_manifest_gate import (MAX_WRAPPER_BYTES, GateError, ManifestError,
                                          validate_plan, verify_manifest_wrapper)
from dependency_osv_manifest_transport import (TOKEN_ENV, TOKEN_FORMAT, TransportError, download_manifest)
from dependency_osv_selected_archives import ArchiveError, retrieve_selected
from dependency_osv_selected_offline import StageError, stage_verified

WORKFLOW_PATH = ".github/workflows/central-osv-smoke.yml"
EXPECTED_RUN_ENV = "CENTRAL_OSV_EXPECTED_PRODUCER_RUN"
CONFIRM_ENV = "CENTRAL_OSV_SMOKE_CONFIRMED"
REQUIRED = ("Packagist",)
MAX_PAYLOAD = MAX_WRAPPER_BYTES + DOWNLOAD_BUDGETS["Packagist"] + WRAPPER_ALLOWANCE


class SmokeError(ValueError):
    """Fixed diagnostic only; never include credentials, signed URLs or raw response data."""


def approved_run(env):
    """Defence in depth alongside the workflow's main-only manual dispatch guard."""
    expected = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/main",
        CONFIRM_ENV: "true",
    }
    if (any(env.get(k) != v for k, v in expected.items())
            or not re.fullmatch(r"[0-9a-f]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise SmokeError("Live smoke test requires confirmed first-attempt central main dispatch")
    run = env.get(EXPECTED_RUN_ENV, "")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run):
        raise SmokeError("Live smoke test requires an explicit valid central producer run ID")
    return run


def approved_plan(plan, expected_run, now):
    """Never choose a different producer or ecosystem than the operator approved."""
    validate_plan(plan, now)
    if plan["producer"]["runId"] != expected_run:
        raise SmokeError("Selected central producer differs from explicitly approved run")
    if (plan["requiredEcosystems"] != list(REQUIRED)
            or len(plan["selectedArchives"]) != 1
            or plan["plannedArtifactBytes"] > MAX_PAYLOAD):
        raise SmokeError("Live smoke test selection or transfer budget inconsistent")
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    # Do not inherit the credential in child processes, or include it in evidence.
    token = os.environ.pop(TOKEN_ENV, None)
    evidence = {"schemaVersion": 1, "status": "Review required",
                "scope": "Live central Packagist manifest/archive transfer and staging only; no scan",
                "syntheticOnly": False, "requiredEcosystems": list(REQUIRED),
                "maxArtifactPayloadBytes": MAX_PAYLOAD,
                "approvedDispatchVerified": False, "approvedProducerMatched": False,
                "manifestTransferAttempted": False, "manifestVerified": False,
                "advisoryArchiveRetrievalStageStarted": False, "selectedArchivesVerified": False,
                "stageVerified": False, "temporaryFilesCleaned": False,
                "liveDatabaseVerified": False, "scannerExecuted": False, "readyForScanning": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        expected_run = approved_run(os.environ)
        evidence["approvedDispatchVerified"] = True
        evidence["approvedProducerRunId"] = expected_run
        if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
            raise SmokeError("Repository Actions read credential missing or invalid")
        clock = lambda: datetime.now(timezone.utc)
        plan = approved_plan(public_plan(list(REQUIRED), clock()), expected_run, clock())
        evidence["approvedProducerMatched"] = True
        evidence["producer"] = plan["producer"]
        evidence["plannedArtifactPayloadBytes"] = plan["plannedArtifactBytes"]
        with tempfile.TemporaryDirectory(prefix="osv-live-packagist-smoke-") as directory:
            root = Path(directory)
            receive, db = root / "receive", root / "db"
            receive.mkdir()
            evidence["manifestTransferAttempted"] = True
            manifest_path = download_manifest(plan, token, receive, clock())
            verify_manifest_wrapper(manifest_path, plan, clock())
            evidence["manifestVerified"] = True
            evidence["advisoryArchiveRetrievalStageStarted"] = True
            retrieved = retrieve_selected(manifest_path, plan, token, receive, clock=clock)
            evidence["selectedArchivesVerified"] = True
            staged = stage_verified(receive, db, manifest_path, plan, retrieved, clock(), kind="live")
            # Keep only bounded structured evidence; do not publish either ZIP or the database directory.
            manifest_ref = plan["manifestArtifact"]
            evidence["manifestArtifact"] = {k: manifest_ref[k] for k in
                                            ("artifactId", "sizeBytes", "artifactDigest")}
            evidence["verifiedArchives"] = staged["verifiedArchives"]
            evidence["verifiedInnerArchiveBytes"] = staged["verifiedArchiveBytes"]
            evidence["verifiedArtifactPayloadBytes"] = (manifest_ref["sizeBytes"]
                                                        + retrieved["verifiedArchiveWrapperBytes"])
            if evidence["verifiedArtifactPayloadBytes"] != plan["plannedArtifactBytes"]:
                raise SmokeError("Verified artifact payload differs from approved plan")
            evidence["stageVerified"] = True
        evidence["temporaryFilesCleaned"] = True
        evidence["liveDatabaseVerified"] = True
        evidence["status"] = "Pass"
    except (SmokeError, PlanError, GateError, ManifestError, TransportError, ArchiveError, StageError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Live central Packagist smoke test unavailable or inconsistent"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Live central Packagist transfer and staging:", evidence["status"])
    if evidence["status"] == "Pass":
        print("Approved producer run:", evidence["approvedProducerRunId"])
        print("Verified artifact payload bytes:", evidence["verifiedArtifactPayloadBytes"])
        print("Verified inner Packagist archive bytes:", evidence["verifiedInnerArchiveBytes"])
    if "reason" in evidence:
        print("Live smoke diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
