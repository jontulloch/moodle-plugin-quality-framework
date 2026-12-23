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
from dependency_control_capture import capture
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


def validate_metadata(data):
    if (not isinstance(data, dict) or data.get("name") != "npm" or data.get("version") != VERSION
            or data.get("deprecated") or data.get("engines", {}).get("node") != ENGINES):
        raise ValueError("Unexpected npm candidate")
    dist = data.get("dist")
    if not isinstance(dist, dict) or dist.get("tarball") != ARCHIVE:
        raise ValueError("Unexpected archive origin")
    integrity = dist.get("integrity")
    # Accept only npm's single canonical SHA-512 SRI value.
    if not isinstance(integrity, str) or not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
        raise ValueError("Invalid integrity metadata")
    try:
        raw = base64.b64decode(integrity[7:], validate=True)
    except binascii.Error:
        raise ValueError("Invalid integrity metadata") from None
    if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != integrity[7:]:
        raise ValueError("Invalid integrity metadata")
    return integrity


class Transport:
    def __init__(self, root):
        self.root = root
        self.stage = 0

    def request(self, url, head=False):
        if (url, head) != ((METADATA, False), (ARCHIVE, True))[min(self.stage, 1)] or self.stage >= 2:
            raise ValueError("Request outside scope")
        self.stage += 1
        args = ["curl", "--disable", "--silent", "--fail", "--proto", "=https", "--noproxy", "*",
                "--connect-timeout", "5", "--max-time", "15", "--header", "Accept-Encoding: identity"]
        if head:
            args.extend(["--head", "--header", "Accept: application/octet-stream, application/gzip, application/x-gzip"])
        else:
            args.extend(["--include", "--max-filesize", str(MAX_GET), "--header", "Accept: application/json"])
        args.append(url)
        raw, _, status, _ = capture(args, cwd=self.root, env={"PATH": os.defpath, "HOME": str(self.root)},
                                    timeout=20, stdout_limit=MAX_HEAD if head else MAX_GET)
        if status:
            raise ValueError("Metadata unavailable")
        if head:
            return parse(raw, head=True, head_types=("application/octet-stream", "application/gzip", "application/x-gzip"))
        return parse(raw)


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
    try:
        approved(os.environ)
        with tempfile.TemporaryDirectory() as temp:
            report["metadata"] = collect(Transport(Path(temp)))
        report["status"] = "Review required"
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        pass
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if "metadata" in report else 1


if __name__ == "__main__":
    raise SystemExit(main())
