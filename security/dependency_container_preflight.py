"""Guarded, metadata-only Grype/MariaDB preflight. Never retrieves archives."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_container_scan_plan import IMAGE, RELEASE, validate_release, validate_db, plan
from dependency_control_capture import capture
from dependency_packages import unique

REPO = "jontulloch/moodle-plugin-quality-framework"
WORKFLOW = ".github/workflows/container-scanner-preflight.yml"
API = "https://api.github.com/repos/anchore/grype"
DB_BASE = "https://grype.anchore.io/databases/v6/"
TAG_SHA = "38378acaa26c87c614be53598075072e6e2589f4"
COMMIT_SHA = "f28c64817b91de352e6ecc6e90303b644c627b70"
RELEASE_ID = 486448941
SCHEMA = "v6.1.11"  # Reviewed constants at the exact commit, not a runtime assertion.
GETS = (API + "/releases/tags/" + RELEASE, API + "/git/refs/tags/" + RELEASE,
        API + "/git/tags/" + TAG_SHA, API + "/git/commits/" + COMMIT_SHA,
        DB_BASE + "latest.json")
MAX_GET = 262144
MAX_HEAD = 16384


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": "1483418602",
                "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "CONTAINER_PREFLIGHT_CONFIRMED": "true"}
    if (any(env.get(k) != v for k, v in expected.items())
            or not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise ValueError("Unapproved dispatch")


def parse(raw, head=False, head_types=("application/zstd", "application/x-zstd", "application/octet-stream")):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= (MAX_HEAD if head else MAX_GET):
        raise ValueError("Metadata response outside budget")
    header, sep, body = raw.partition(b"\r\n\r\n")
    if not sep or len(header) > MAX_HEAD:
        raise ValueError("Invalid metadata header")
    lines = header.decode("ascii").split("\r\n")
    if not re.fullmatch(r"HTTP/(?:1\.0|1\.1|2|3) 200(?: .*)?", lines[0]):
        raise ValueError("Unexpected status")
    fields = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        name = name.lower()
        if not sep or not re.fullmatch(r"[a-z0-9-]+", name) or name in ("location", "link", "content-range"):
            raise ValueError("Redirected, partial or invalid metadata")
        if name in fields and name in ("content-type", "content-length", "content-encoding", "transfer-encoding"):
            raise ValueError("Ambiguous metadata")
        fields[name] = value.strip()
    if fields.get("content-encoding", "identity").lower() != "identity":
        raise ValueError("Unexpected response encoding")
    length = fields.get("content-length")
    if length is not None and not re.fullmatch(r"[0-9]{1,12}", length):
        raise ValueError("Invalid content length")
    kind = fields.get("content-type", "").split(";")[0].strip().lower()
    if head:
        if body or length is None or "transfer-encoding" in fields or kind not in head_types:
            raise ValueError("Archive size unavailable from unambiguous HEAD")
        size = int(length)
        if size <= 0:
            raise ValueError("Invalid archive size")
        return size
    if kind != "application/json" or (length is not None and int(length) != len(body)):
        raise ValueError("Incomplete or non-JSON response")
    obj = json.loads(body.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("Invalid metadata object")
    return obj


class Transport:
    def __init__(self, root):
        self.root = root
        self.records = []
        self.seen = set()
        self.archive = None

    def set_archive(self, listing, now):
        validate_db(listing, now)
        if listing["schemaVersion"] != SCHEMA:
            raise ValueError("Unreviewed DB schema")
        self.archive = DB_BASE + listing["path"]

    def request(self, url, head=False):
        if ((head and (self.archive is None or url != self.archive))
                or (not head and url not in GETS)
                or (url, head) in self.seen or len(self.seen) >= 6):
            raise ValueError("Metadata request outside scope")
        self.seen.add((url, head))
        labels = ("release", "tag reference", "tag object", "commit", "DB listing")
        record = {"kind": "archive HEAD" if head else labels[GETS.index(url)], "completed": False}
        self.records.append(record)
        args = ["curl", "--disable", "--silent", "--fail", "--proto", "=https", "--noproxy", "*",
                "--connect-timeout", "5", "--max-time", "15", "--header", "Accept-Encoding: identity"]
        if head:
            args.extend(["--head", "--header", "Accept: application/zstd, application/octet-stream"])
        else:
            args.extend(["--include", "--max-filesize", str(MAX_GET), "--header", "Accept: application/json"])
        if url.startswith(API + "/"):
            args.extend(["--header", "X-GitHub-Api-Version: 2022-11-28"])
        args.append(url)
        raw, _, code, metrics = capture(args, cwd=self.root, env={"PATH": os.defpath, "HOME": str(self.root)},
                                        timeout=20, stdout_limit=MAX_HEAD if head else MAX_GET)
        if code:
            raise ValueError("Metadata request unavailable")
        result = parse(raw, head)
        record.update(completed=True, metrics=metrics)
        return result


def collect(transport, now):
    release = transport.request(GETS[0])
    if release.get("id") != RELEASE_ID or release.get("immutable") is not True:
        raise ValueError("Unexpected immutable release identity")
    validate_release(release)
    tag = transport.request(GETS[1])
    if tag.get("ref") != "refs/tags/" + RELEASE or tag.get("object") != {
            "sha": TAG_SHA, "type": "tag", "url": GETS[2]}:
        raise ValueError("Release tag changed")
    obj = transport.request(GETS[2])
    if obj.get("sha") != TAG_SHA or obj.get("tag") != RELEASE or obj.get("object") != {
            "sha": COMMIT_SHA, "type": "commit", "url": GETS[3]}:
        raise ValueError("Release commit changed")
    commit = transport.request(GETS[3])
    if commit.get("sha") != COMMIT_SHA or commit.get("verification", {}).get("verified") is not True:
        raise ValueError("Commit verification metadata unavailable")
    listing = transport.request(GETS[4])
    transport.set_archive(listing, now)
    size = transport.request(transport.archive, head=True)
    result = plan(IMAGE, release, listing, size, now)
    return {"releaseMetadataVerified": True, "commitMetadataVerified": True,
            "tagSignatureReportedVerified": obj.get("verification", {}).get("verified") is True,
            "sourceSchemaMatched": True, "archiveHeadBytes": size, "planning": result}


def render(report):
    lines = ["# Public container scanner metadata preflight", "",
             "**Generation:** " + report["status"],
             "**Vulnerability assessment:** Not assessed", "",
             "Only release, tag, commit, DB listing and archive HEAD metadata. No archive downloaded or executed."]
    if "observation" in report:
        row = report["observation"]
        lines += ["", "**Archive size (HEAD, not measured transfer):** " + str(row["archiveHeadBytes"]) + " bytes",
                  "**Planning:** " + row["planning"]["status"],
                  "**Signature verification / runtime compatibility / acquisition approval:** Not verified"]
    if "reason" in report:
        lines += ["", report["reason"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"schemaVersion": 1, "status": "Unavailable", "vulnerabilityAssessment": "Not assessed",
              "downloadAuthorized": False, "scannerExecuted": False, "archiveDownloaded": False,
              "signatureVerified": False, "runtimeCompatibilityVerified": False,
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "transfers": []}
    try:
        approved(os.environ)
        with tempfile.TemporaryDirectory(prefix="container-preflight-") as temp:
            transport = Transport(Path(temp))
            report["transfers"] = transport.records
            report["observation"] = collect(transport, datetime.now(timezone.utc))
            report["status"] = "Completed"
    except (ValueError, TypeError, AttributeError, KeyError, OSError, RuntimeError, subprocess.SubprocessError):
        report["reason"] = "Dispatch, release identity, DB metadata or archive size unavailable or inconsistent"
    report["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = render(report)
    args.output.with_name("container-preflight-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    return 0 if report["status"] == "Completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
