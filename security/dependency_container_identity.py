"""Metadata-only OCI image identity pilot for fixed public CI pull digests."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from dependency_control_capture import capture
from dependency_packages import unique

REPO = "jontulloch/moodle-plugin-quality-framework"
WORKFLOW = ".github/workflows/container-identity-pilot.yml"
MAX_RESPONSE = 262144
SOURCE_RUN = 50348094089
# Observed Docker pull summary digests in the successful PR 20 run.
# These are not assertions about the running container's platform or package inventory.
IMAGES = (
    ("library/mariadb", "10.11", "sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71"),
    ("library/postgres", "16", "sha256:a58e0deb74f7f4e9241cabc21dc18b9ba9d1e6d311fe099edbfd52fc8692c811"),
    ("selenium/standalone-chrome", "4", "sha256:581f15bc9b0c9a57bab3fdc1c46341e3b769e0d3a342639242bdee5855d9c905"),
)
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
REGISTRY = "https://registry-1.docker.io/v2/"
AUTH = "https://auth.docker.io/token?"
INDEX = {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST = {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}
ACCEPT = ", ".join(sorted(INDEX | MANIFEST))


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": "1483418602",
                "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "CONTAINER_IDENTITY_CONFIRMED": "true"}
    if (any(env.get(k) != v for k, v in expected.items()) or
            not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", "")) or
            not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise ValueError("Unapproved dispatch")


def parse_http(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_RESPONSE:
        raise ValueError("Response budget exceeded")
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep or len(head) > 16384:
        raise ValueError("Invalid headers")
    lines = head.decode("ascii").split("\r\n")
    if not re.fullmatch(r"HTTP/(?:1\.0|1\.1|2|3) 200(?: .*)?", lines[0]):
        raise ValueError("Non-success response")
    headers = {}
    for line in lines[1:]:
        key, colon, val = line.partition(":")
        key = key.lower()
        if not colon or not re.fullmatch(r"[a-z0-9-]+", key) or key == "location":
            raise ValueError("Malformed or redirected response")
        if key in headers and key in ("content-type", "content-length", "docker-content-digest"):
            raise ValueError("Ambiguous response headers")
        headers[key] = val.strip()
    if "content-length" in headers and (not headers["content-length"].isdigit() or
                                        int(headers["content-length"]) != len(body)):
        raise ValueError("Incomplete response")
    return headers, body


def json_object(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("Expected object")
    return data


def token_from_response(headers, body):
    if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise ValueError("Unexpected token metadata type")
    data = json_object(body)
    token = data.get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,12000}", token):
        raise ValueError("Invalid anonymous registry token")
    if "access_token" in data and data["access_token"] != token:
        raise ValueError("Ambiguous registry token")
    return token


def manifest_from_response(headers, content, expected):
    if not DIGEST.fullmatch(expected) or headers.get("docker-content-digest") != expected:
        raise ValueError("Manifest digest header mismatch")
    if "sha256:" + hashlib.sha256(content).hexdigest() != expected:
        raise ValueError("Manifest bytes digest mismatch")
    data = json_object(content)
    media = headers.get("content-type", "").split(";")[0].strip().lower()
    if data.get("schemaVersion") != 2 or data.get("mediaType") != media or media not in INDEX | MANIFEST:
        raise ValueError("Unsupported manifest format")
    return media, data


def amd64_child(index):
    if not isinstance(index.get("manifests"), list) or not 0 < len(index["manifests"]) <= 128:
        raise ValueError("Invalid index descriptors")
    matches = [entry for entry in index["manifests"] if isinstance(entry.get("platform"), dict)
               and entry["platform"].get("os") == "linux" and entry["platform"].get("architecture") == "amd64"
               and entry["platform"].get("variant", "") in ("", "v1")]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous linux/amd64 descriptor")
    row = matches[0]
    if (not isinstance(row.get("digest"), str) or not DIGEST.fullmatch(row["digest"])
            or row.get("mediaType") not in MANIFEST or type(row.get("size")) is not int
            or not 0 < row["size"] <= MAX_RESPONSE):
        raise ValueError("Invalid platform manifest descriptor")
    return row["digest"], row["size"], row["mediaType"]


def manifest_evidence(data):
    config = data["config"]
    layers = data["layers"]
    if not isinstance(layers, list) or not 0 < len(layers) <= 256:
        raise ValueError("Invalid layer list")
    for entry in [config] + layers:
        if (not isinstance(entry.get("digest"), str) or not DIGEST.fullmatch(entry["digest"])
                or type(entry.get("size")) is not int or entry["size"] < 0):
            raise ValueError("Invalid image descriptor")
    return {"configDigest": config["digest"], "layerCount": len(layers),
            "declaredLayerBytes": sum(entry["size"] for entry in layers)}


class Transport:
    """Exactly one anonymous token and up to two manifest GETs per fixed repository."""
    def __init__(self, root):
        self.root = root
        self.transfers = []
        self.expected = {name: digest for name, _, digest in IMAGES}
        self.children = {}
        self.seen = set()

    def request(self, name, digest=None, token=None):
        if name not in self.expected or (name, digest) in self.seen or len(self.seen) >= 9:
            raise ValueError("Transfer outside fixed scope")
        if digest is None:
            if token is not None:
                raise ValueError("Unexpected token")
            url = AUTH + urlencode({"service": "registry.docker.io", "scope": "repository:" + name + ":pull"})
            header, stdin = "Accept: application/json", None
        else:
            if digest not in (self.expected[name], self.children.get(name)) or not DIGEST.fullmatch(digest):
                raise ValueError("Digest outside validated scope")
            if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,12000}", token):
                raise ValueError("Invalid anonymous token")
            url = REGISTRY + name + "/manifests/" + digest
            header, stdin = "Accept: " + ACCEPT, ("Authorization: Bearer " + token + "\n").encode()
        self.seen.add((name, digest))
        record = {"repository": name, "requestKind": "anonymous token" if digest is None else "manifest",
                  "digest": digest, "completed": False}
        self.transfers.append(record)
        args = ["curl", "--disable", "--silent", "--fail", "--include", "--proto", "=https",
                "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15", "--max-filesize",
                str(MAX_RESPONSE), "--header", header]
        if stdin:
            args.extend(["--header", "@-"])
        args.append(url)
        raw, _, code, metrics = capture(args, cwd=self.root, env={"PATH": os.defpath, "HOME": str(self.root)},
                                        timeout=20, stdout_limit=MAX_RESPONSE, stdin_bytes=stdin)
        if code:
            raise ValueError("Public metadata request unavailable")
        headers, body = parse_http(raw)
        record.update(completed=True, metrics=metrics)
        return headers, body


def resolve(transport, name, tag, digest):
    if (name, tag, digest) not in IMAGES:
        raise ValueError("Unapproved image identity")
    result = {"repository": name, "declaredTag": tag, "observedPullDigest": digest,
              "observedInRun": SOURCE_RUN, "identityStatus": "Not assessed",
              "vulnerabilityAssessment": "Not assessed", "platformManifestDigest": None,
              "platform": None}
    try:
        token = token_from_response(*transport.request(name))
        headers, body = transport.request(name, digest, token)
        media, data = manifest_from_response(headers, body, digest)
        result["pullDigestVerified"] = True
        if media not in INDEX:
            result["reason"] = "Single manifest digest verified; platform not independently identified"
            return result
        child, size, kind = amd64_child(data)
        transport.children[name] = child
        heads, content = transport.request(name, child, token)
        child_media, child_data = manifest_from_response(heads, content, child)
        if len(content) != size or child_media != kind:
            raise ValueError("Platform descriptor inconsistent")
        result.update(manifest_evidence(child_data))
        result.update(identityStatus="Registry metadata verified", platform="linux/amd64",
                      platformManifestDigest=child)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RuntimeError, subprocess.SubprocessError):
        result["reason"] = "Public identity, transfer or platform metadata unavailable or inconsistent"
    return result


def render(report):
    lines = ["# Public CI container identity pilot", "",
             "**Generation:** " + report["status"],
             "**Vulnerability assessment:** Not assessed", "",
             "Fixed pull digests observed in successful CI run 50348094089. Registry metadata only; no layers pulled or containers executed.",
             "The selected linux/amd64 descriptor is not proof of the architecture actually run or of package vulnerability coverage.", "",
             "| Public image | Identity result | Vulnerability status |", "|---|---|---|"]
    for row in report["observations"]:
        lines.append(f"| {row['repository']}:{row['declaredTag']} | {row['identityStatus']} | Not assessed |")
    if "reason" in report:
        lines.extend(["", report["reason"]])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"schemaVersion": 1, "status": "Unavailable", "scope": "Fixed public pull digest metadata",
              "vulnerabilityAssessment": "Not assessed", "completeAdvisoryCoverage": False,
              "deploymentVerified": False, "sourceRunId": SOURCE_RUN, "testedRevision": os.getenv("GITHUB_SHA", ""),
              "observations": [], "transfers": []}
    try:
        approved(os.environ)
        with tempfile.TemporaryDirectory(prefix="container-identity-") as temp:
            transport = Transport(Path(temp))
            report["observations"] = [resolve(transport, *row) for row in IMAGES]
            report["transfers"] = transport.transfers
        report["status"] = ("Completed" if all(row["identityStatus"] == "Registry metadata verified"
                                                 for row in report["observations"]) else "Partial")
    except (ValueError, OSError, RuntimeError):
        report["reason"] = "Dispatch or identity generation unavailable"
    report["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = render(report)
    args.output.with_name("container-identity-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    return 0 if report["status"] == "Completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
