"""One approved npm range probe, never a package acquisition or verifier run."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import dependency_container_verifier_package_preflight as metadata
from dependency_container_preflight import MAX_HEAD
from dependency_control_capture import CaptureLimitError, capture
from dependency_container_scan_plan import OTHER_CAP, TOTAL_CAP

WORKFLOW = ".github/workflows/container-verifier-range-preflight.yml"
ARCHIVE_TYPES = ("application/octet-stream", "application/gzip", "application/x-gzip")


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": metadata.REPO,
                "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": metadata.REPO + "/" + WORKFLOW + "@refs/heads/main",
                "VERIFIER_RANGE_CONFIRMED": "true"}
    if any(env.get(key) != value for key, value in expected.items()):
        raise metadata.PreflightError("dispatch_rejected")


def parse_range(raw):
    """Return advertised total only from a strict single-byte HTTP 206 response."""
    if not isinstance(raw, bytes) or len(raw) > MAX_HEAD + 1:
        raise metadata.PreflightError("range_capture_limit")
    header, separator, body = raw.partition(b"\r\n\r\n")
    if not separator or len(header) + len(separator) > MAX_HEAD:
        raise metadata.PreflightError("range_header_invalid")
    try:
        lines = header.decode("ascii").split("\r\n")
    except UnicodeError:
        raise metadata.PreflightError("range_header_invalid") from None
    if not re.fullmatch(r"HTTP/(?:1\.0|1\.1|2|3) 206(?: .*)?", lines[0]):
        raise metadata.PreflightError("range_not_honored")
    fields = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        name = name.lower()
        if (not sep or not re.fullmatch(r"[a-z0-9-]+", name)
                or name in ("location", "link", "transfer-encoding")
                or name in fields and name in ("content-range", "content-length",
                                                "content-type", "content-encoding")):
            raise metadata.PreflightError("range_header_ambiguous")
        fields[name] = value.strip()
    if (fields.get("content-length") != "1" or len(body) != 1
            or fields.get("content-encoding", "identity").lower() != "identity"
            or fields.get("content-type", "").split(";")[0].strip().lower() not in ARCHIVE_TYPES):
        raise metadata.PreflightError("range_body_or_type_invalid")
    match = re.fullmatch(r"bytes 0-0/([1-9][0-9]{0,11})", fields.get("content-range", ""))
    if not match or int(match[1]) <= 1:
        raise metadata.PreflightError("range_total_unavailable")
    return int(match[1])


def run_capture(args, root, limit, timeout):
    try:
        return capture(args, cwd=root, env={"PATH": os.defpath, "HOME": str(root)},
                       timeout=timeout, stdout_limit=limit)
    except CaptureLimitError:
        raise metadata.PreflightError("range_capture_limit") from None
    except subprocess.TimeoutExpired:
        raise metadata.PreflightError("range_timeout") from None
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise metadata.PreflightError("range_transport_unavailable") from None


def check_curl(root):
    # curl >=8.4 enforces --max-filesize even if the server omits Content-Length.
    raw, _, status, _ = run_capture(["curl", "--disable", "--version"], root, 4096, 5)
    match = re.match(rb"curl ([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?:[ \r\n]|$)", raw)
    if status or not match or tuple(int(v) for v in match.groups()) < (8, 4, 0):
        raise metadata.PreflightError("curl_size_limit_unavailable")


def range_once(root, record):
    # One exact URL, no retries, redirects, proxy, credentials, decompression or files.
    args = ["curl", "--disable", "--silent", "--fail", "--proto", "=https",
            "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15",
            "--include", "--range", "0-0", "--max-filesize", "1", "--limit-rate", "1024",
            "--header", "Accept-Encoding: identity",
            "--header", "Accept: application/octet-stream, application/gzip, application/x-gzip",
            metadata.ARCHIVE]
    raw, _, status, metrics = run_capture(args, root, MAX_HEAD + 1, 20)
    record["curlExitCode"] = status
    record["metrics"] = {key: metrics[key] for key in ("elapsedMs", "stdoutBytes", "stderrBytes")
                         if key in metrics}
    if status:
        raise metadata.PreflightError("range_curl_failed")
    size = parse_range(raw)
    record["completed"] = True
    record["acceptedPayloadBytes"] = 1
    return size


def collect(root, report):
    check_curl(root)
    report["curlSizeLimitSupported"] = True
    transport = metadata.Transport(root)
    report["requests"] = transport.records
    integrity = metadata.validate_metadata(transport.request(metadata.METADATA))
    record = {"request": "archive_range_0_0", "completed": False}
    report["requests"].append(record)
    size = range_once(root, record)
    return {"version": metadata.VERSION, "registryIntegrity": integrity,
            "archiveRangeAdvertisedBytes": size, "overheadCap": OTHER_CAP,
            "aggregateCap": TOTAL_CAP, "archiveAloneFitsOverhead": size <= OTHER_CAP,
            "trustMaterialAndTotalCostVerified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"status": "Unavailable", "dispatchApproved": False,
              "curlSizeLimitSupported": False, "requests": [],
              "verifierTrusted": False, "publisherSignatureVerified": False,
              "downloadAuthorized": False, "scannerExecuted": False,
              "vulnerabilityAssessment": "Not assessed"}
    try:
        approved(os.environ)
        report["dispatchApproved"] = True
        with tempfile.TemporaryDirectory() as tmp:
            report["metadata"] = collect(Path(tmp), report)
        report["status"] = "Review required"
    except metadata.PreflightError as exc:
        report["failureCode"] = str(exc)
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        report["failureCode"] = "unexpected_failure"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if "metadata" in report else 1


if __name__ == "__main__":
    raise SystemExit(main())
