"""Fixed npm candidate metadata only. No tarball GET, installation or execution."""
import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from dependency_container_preflight import parse, MAX_GET, MAX_HEAD
from dependency_control_capture import CaptureLimitError, capture
from dependency_container_scan_plan import OTHER_CAP

REPO = "jontulloch/moodle-plugin-quality-framework"
WORKFLOW = ".github/workflows/container-verifier-package-preflight.yml"
VERSION = "12.2.3"
METADATA = "https://registry.npmjs.org/npm/" + VERSION
ARCHIVE = "https://registry.npmjs.org/npm/-/npm-" + VERSION + ".tgz"
ENGINES = "^22.22.2 || ^24.15.0 || >=26.0.0"


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO,
                "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "VERIFIER_METADATA_CONFIRMED": "true"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ValueError("Unapproved dispatch")


class PreflightError(ValueError):
    """Only fixed diagnostic codes; never include response contents."""


def validate_metadata(data):
    if not isinstance(data, dict) or data.get("name") != "npm" or data.get("version") != VERSION:
        raise PreflightError("candidate_identity")
    if data.get("deprecated"):
        raise PreflightError("candidate_deprecated")
    engines = data.get("engines")
    if not isinstance(engines, dict) or engines.get("node") != ENGINES:
        raise PreflightError("candidate_node_requirement")
    dist = data.get("dist")
    if not isinstance(dist, dict) or dist.get("tarball") != ARCHIVE:
        raise PreflightError("archive_origin")
    integrity = dist.get("integrity")
    # Accept only npm's single canonical SHA-512 SRI value.
    if not isinstance(integrity, str) or not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
        raise PreflightError("registry_integrity")
    try:
        raw = base64.b64decode(integrity[7:], validate=True)
    except binascii.Error:
        raise PreflightError("registry_integrity") from None
    if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != integrity[7:]:
        raise PreflightError("registry_integrity")
    return integrity


class Transport:
    def __init__(self, root):
        self.root = root
        self.stage = 0
        self.records = []

    def request(self, url, head=False):
        if (url, head) != ((METADATA, False), (ARCHIVE, True))[min(self.stage, 1)] or self.stage >= 2:
            raise ValueError("Request outside scope")
        self.stage += 1
        record = {"request": "archive_head" if head else "registry_metadata", "completed": False}
        self.records.append(record)
        args = ["curl", "--disable", "--silent", "--fail", "--proto", "=https", "--noproxy", "*",
                "--connect-timeout", "5", "--max-time", "15", "--header", "Accept-Encoding: identity"]
        if head:
            args.extend(["--head", "--header", "Accept: application/octet-stream, application/gzip, application/x-gzip"])
        else:
            args.extend(["--include", "--max-filesize", str(MAX_GET), "--header", "Accept: application/json"])
        args.append(url)
        try:
            raw, _, status, metrics = capture(args, cwd=self.root, env={"PATH": os.defpath, "HOME": str(self.root)},
                                              timeout=20, stdout_limit=MAX_HEAD if head else MAX_GET)
        except CaptureLimitError:
            raise PreflightError("capture_limit") from None
        except subprocess.TimeoutExpired:
            raise PreflightError("capture_timeout") from None
        except (OSError, RuntimeError, subprocess.SubprocessError):
            raise PreflightError("transport_unavailable") from None
        record["curlExitCode"] = status
        record["metrics"] = {key: metrics[key] for key in ("elapsedMs", "stdoutBytes", "stderrBytes") if key in metrics}
        if status:
            raise PreflightError("curl_failed")
        # Report only header presence and recognized types, never raw values.
        header, _, body = raw.partition(b"\r\n\r\n")
        lines = header.split(b"\r\n")[1:]
        fields = [line.partition(b":") for line in lines]
        names = [name.lower() for name, sep, _ in fields if sep]
        types = [value.strip().lower().split(b";")[0].strip()
                 for name, sep, value in fields if sep and name.lower() == b"content-type"]
        recognized = {b"application/json": "json", b"application/octet-stream": "octet_stream",
                      b"application/gzip": "gzip", b"application/x-gzip": "x_gzip"}
        record["headerEvidence"] = {
            "contentLengthPresent": b"content-length" in names,
            "transferEncodingPresent": b"transfer-encoding" in names,
            "locationPresent": b"location" in names,
            "linkPresent": b"link" in names,
            "contentRangePresent": b"content-range" in names,
            "contentType": recognized.get(types[0], "other") if len(types) == 1 else "missing_or_ambiguous",
            "bodyPresent": bool(body),
        }
        # Only fixed classifications, not HTTP headers, URLs or response bodies.
        try:
            if head:
                result = parse(raw, head=True, head_types=("application/octet-stream", "application/gzip", "application/x-gzip"))
            else:
                result = parse(raw)
        except (ValueError, UnicodeError) as exc:
            known = {
                "Metadata response outside budget": "response_budget",
                "Invalid metadata header": "response_header",
                "Unexpected status": "http_status",
                "Redirected, partial or invalid metadata": "response_scope",
                "Ambiguous metadata": "response_ambiguous",
                "Unexpected response encoding": "response_encoding",
                "Invalid content length": "response_length",
                "Archive size unavailable from unambiguous HEAD": "head_size_unavailable",
                "Invalid archive size": "head_size_invalid",
                "Incomplete or non-JSON response": "response_json_type_or_length",
                "Invalid metadata object": "response_object",
            }
            raise PreflightError(known.get(str(exc), "response_parse")) from None
        record["completed"] = True
        return result


def collect(transport):
    integrity = validate_metadata(transport.request(METADATA))
    size = transport.request(ARCHIVE, head=True)
    if type(size) is not int or size <= 0:
        raise ValueError("Invalid size")
    return {"version": VERSION, "registryIntegrity": integrity, "archiveHeadBytes": size,
            "overheadCap": OTHER_CAP, "archiveAloneFitsOverhead": size <= OTHER_CAP,
            "trustMaterialAndTotalCostVerified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"status": "Unavailable", "verifierTrusted": False, "publisherSignatureVerified": False,
              "downloadAuthorized": False, "scannerExecuted": False, "vulnerabilityAssessment": "Not assessed"}
    report["requests"] = []
    report["dispatchApproved"] = False
    try:
        approved(os.environ)
        report["dispatchApproved"] = True
        with tempfile.TemporaryDirectory() as temp:
            transport = Transport(Path(temp))
            report["requests"] = transport.records
            report["metadata"] = collect(transport)
        report["status"] = "Review required"
    except PreflightError as exc:
        report["failureCode"] = str(exc)
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        report["failureCode"] = "unexpected_failure" if report["dispatchApproved"] else "dispatch_rejected"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if "metadata" in report else 1


if __name__ == "__main__":
    raise SystemExit(main())
