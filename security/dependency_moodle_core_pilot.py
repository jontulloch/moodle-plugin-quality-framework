"""Opt-in Moodle core release matching against a small reviewed advisory sample.

Only fourteen immutable public release metadata files are accepted. This is not an
installation attestation, a comprehensive advisory feed, or a release gate.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError
REPOSITORY = "jontulloch/moodle-plugin-quality-framework"
REPOSITORY_ID = 1483418602

WORKFLOW_PATH = ".github/workflows/moodle-core-advisory-pilot.yml"
CONFIRM_ENV = "MOODLE_CORE_PILOT_CONFIRMED"
MAX_METADATA = 4096
REVIEWED_ON = "2026-12-18"
RELEASE_SOURCE = "https://moodledev.io/general/releases"
ADVISORY_SOURCE = "https://moodle.org/security/index.php?o=3&p=3"
RECENT_ADVISORY_SOURCE = "https://moodle.org/security/"
RAW_ROOT = "https://raw.githubusercontent.com/moodle/moodle/"
CONTROL_RELEASES = [
    {
        "release": "4.5.12",
        "tag": "v4.5.12",
        "revision": "b9315ff5cb42e11b40c972f3f7194ba8b0c0bbf8",
        "metadataPath": "version.php",
        "metadataSha256": "22ddf5dd4aa062e0f75808e50434225e88b85810bc00027683ec64f5caa36714",
        "versionBuild": "2024100712.00",
        "buildDate": "20260608",
        "branch": "405"
    },
    {
        "release": "4.5.13",
        "tag": "v4.5.13",
        "revision": "8cbae18a2898cfd8266ec91ac206e12004f0ff5f",
        "metadataPath": "version.php",
        "metadataSha256": "4e3d4da53211985d7dedd81e4511043c4dc0158fe6fccec5311ebf5526aa9be5",
        "versionBuild": "2024100713.00",
        "buildDate": "20260810",
        "branch": "405"
    },
    {
        "release": "5.1.5",
        "tag": "v5.1.5",
        "revision": "7637a7b6dac4d4148012d515a2f505b52c6bc248",
        "metadataPath": "public/version.php",
        "metadataSha256": "628e9ca3c235f8824788c9b30ca6e40fb0af7c026f0329141020ad57795522c0",
        "versionBuild": "2025100605.00",
        "buildDate": "20260608",
        "branch": "501"
    },
    {
        "release": "5.1.6",
        "tag": "v5.1.6",
        "revision": "17513f6614237b530de7903fe32117fa026384c2",
        "metadataPath": "public/version.php",
        "metadataSha256": "7d554fe75283e0b7b2f62f0b06425c37467342c8416672882734549a776c0c01",
        "versionBuild": "2025100606.00",
        "buildDate": "20260810",
        "branch": "501"
    },
    {
        "release": "5.2.1",
        "tag": "v5.2.1",
        "revision": "63e16b757ca8fee05b672a27c23ee27cc8f9fabb",
        "metadataPath": "public/version.php",
        "metadataSha256": "d55a33a540b975e0d56af5d3809e013536af767acbd11ff740cfd4bbdec02ce4",
        "versionBuild": "2026042001.00",
        "buildDate": "20260608",
        "branch": "502"
    },
    {
        "release": "5.2.2",
        "tag": "v5.2.2",
        "revision": "acfa383c13dd46c83ca82894a8e95fac273fda33",
        "metadataPath": "public/version.php",
        "metadataSha256": "c34107451caf70e78c56894cede310f63e7fa3d57a3a2283eb8949945a80c324",
        "versionBuild": "2026042002.00",
        "buildDate": "20260810",
        "branch": "502"
    },
    {
        "release": "4.5.16",
        "tag": "v4.5.16",
        "revision": "69ef83ad2948db19595106671f03a1429679c870",
        "metadataPath": "version.php",
        "metadataSha256": "8f49a4374d55fa2ecd74be34401b64aca9f7d451dcdac62633352eb798a4fbe7",
        "versionBuild": "2024100716.00",
        "buildDate": "20261112",
        "branch": "405"
    },
    {
        "release": "4.5.17",
        "tag": "v4.5.17",
        "revision": "9bf85a81cca25af2547355ad8950c40118567833",
        "metadataPath": "version.php",
        "metadataSha256": "f4d1c46451651d2b1df80bd075b98b857b7998a4ba38f5a0e2c0d60380301aa1",
        "versionBuild": "2024100717.00",
        "buildDate": "20261207",
        "branch": "405"
    },
    {
        "release": "5.1.9",
        "tag": "v5.1.9",
        "revision": "939b25ee6be4117f01a0d02e280a3cfa8270a1d9",
        "metadataPath": "public/version.php",
        "metadataSha256": "a65eaf0e39b58be4f0f6452b927b66f5898521baa0b3f9298ad8ad9d619cd712",
        "versionBuild": "2025100609.00",
        "buildDate": "20261112",
        "branch": "501"
    },
    {
        "release": "5.1.10",
        "tag": "v5.1.10",
        "revision": "02de104948d893e69fff1d30bd7d408eb101097c",
        "metadataPath": "public/version.php",
        "metadataSha256": "7d99a73206c81fd1b377b4f7c8356ad77a043ee5e6492af095c729057c480fab",
        "versionBuild": "2025100610.00",
        "buildDate": "20261207",
        "branch": "501"
    },
    {
        "release": "5.2.5",
        "tag": "v5.2.5",
        "revision": "5ce15767f3ab3f74f5e0a593ef225494d214e166",
        "metadataPath": "public/version.php",
        "metadataSha256": "11dc0fba4ea7d6f73fa92d023f23d69b0761d3864eef513baef4d4b1def1bafd",
        "versionBuild": "2026042005.00",
        "buildDate": "20261112",
        "branch": "502"
    },
    {
        "release": "5.2.6",
        "tag": "v5.2.6",
        "revision": "65e86a943503f7c2fbfec3348f3a983b18904244",
        "metadataPath": "public/version.php",
        "metadataSha256": "a78ba8e97a3d8112e6b1a5b9f87a49c8c4ac99e11cf5a69e0c29b0ee4d6b11e9",
        "versionBuild": "2026042006.00",
        "buildDate": "20261207",
        "branch": "502"
    },
    {
        "release": "5.3.1",
        "tag": "v5.3.1",
        "revision": "cfe123f26fc7071981fe949cb16cd5a08a8234f1",
        "metadataPath": "public/version.php",
        "metadataSha256": "57ec970db925e253ceec0575e5d833c6f23e860301b9605d5c93863563f29d90",
        "versionBuild": "2026100501.00",
        "buildDate": "20261112",
        "branch": "503"
    },
    {
        "release": "5.3.2",
        "tag": "v5.3.2",
        "revision": "07e0b772dd712500fb508b6c0515da33f323b1f6",
        "metadataPath": "public/version.php",
        "metadataSha256": "b94c6b4e00e99a18d3e81b02a2f1ffda255d10ab8c33df8553c948cb7d65a8a5",
        "versionBuild": "2026100502.00",
        "buildDate": "20261207",
        "branch": "503"
    }
]
CATALOG_PATH = Path(__file__).with_name("moodle_core_advisory_sample.json")
MAX_CATALOG_BYTES = 32768
SAMPLE_BRANCHES = {"4.5", "5.1", "5.2", "5.3"}
ASSESSMENT = "Review required; sample only, not a complete Moodle security assessment"


class CorePilotError(ValueError):
    """Fixed diagnostic only; never retain raw responses or arbitrary host data."""


def approved_dispatch(env):
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/main",
        CONFIRM_ENV: "true",
    }
    if (any(env.get(key) != value for key, value in expected.items())
            or not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise CorePilotError("Requires confirmed first-attempt central main dispatch")


def release_parts(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", value):
        raise CorePilotError("Not an exact released Moodle version")
    if len(value) > 32:
        raise CorePilotError("Version exceeds limit")
    return tuple(int(x) for x in value.split("."))


def validate_advisories(data):
    """Validate the reviewed local fact catalogue before any transfer."""
    if not isinstance(data, list) or not 1 <= len(data) <= 100:
        raise CorePilotError("Advisory catalogue invalid")
    ids = set()
    for row in data:
        if (not isinstance(row, dict) or set(row) != {"id", "aliases", "severity", "source", "publishedOn", "ranges"}
                or not isinstance(row["id"], str) or not re.fullmatch(r"MSA-\d{2}-\d{4}", row["id"])
                or row["id"] in ids or row["severity"] not in ("Minor", "Serious", "Critical")
                or not isinstance(row["source"], str) or not re.fullmatch(
                    r"https://moodle\.org/(?:security/|security/index\.php\?o=3&p=3|mod/forum/discuss\.php\?d=\d+)", row["source"])
                or not isinstance(row["publishedOn"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["publishedOn"])
                or not isinstance(row["aliases"], list) or not 1 <= len(row["aliases"]) <= 8
                or any(not isinstance(alias, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", alias)
                       for alias in row["aliases"])
                or len(set(row["aliases"])) != len(row["aliases"])
                or not isinstance(row["ranges"], dict) or not row["ranges"]
                or not set(row["ranges"]) <= SAMPLE_BRANCHES):
            raise CorePilotError("Advisory catalogue record invalid")
        ids.add(row["id"])
        for branch, ranges in row["ranges"].items():
            if not isinstance(ranges, dict) or set(ranges) != {"firstAffected", "lastAffected", "fixed"}:
                raise CorePilotError("Advisory sample range invalid")
            first, last, fix = (release_parts(ranges[key]) for key in ("firstAffected", "lastAffected", "fixed"))
            if (".".join(str(x) for x in first[:2]) != branch or first[:2] != last[:2]
                    or last[:2] != fix[:2] or not first <= last < fix):
                raise CorePilotError("Advisory sample range inconsistent")
    return data


def load_advisories():
    with CATALOG_PATH.open("rb") as stream:
        raw = stream.read(MAX_CATALOG_BYTES + 1)
    if not 0 < len(raw) <= MAX_CATALOG_BYTES:
        raise CorePilotError("Advisory catalogue size invalid")
    return validate_advisories(json.loads(raw))


def parse_metadata(raw):
    """Read bounded literal core metadata; refuse plugin metadata and moving builds."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_METADATA:
        raise CorePilotError("Core metadata missing or oversized")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise CorePilotError("Core metadata encoding invalid") from None
    if "$plugin->" in text:
        raise CorePilotError("Plugin minimum version is not core release metadata")
    patterns = {
        "version": r"(\d{10}\.00)",
        "release": r"'(\d+\.\d+\.\d+ \(Build: \d{8}\))'",
        "branch": r"'(\d{3,4})'",
        "maturity": r"(MATURITY_STABLE)",
    }
    result = {}
    for key, pattern in patterns.items():
        start = r"(?m)^[ \t]*\$" + key + r"[ \t]*="
        if len(re.findall(start, text)) != 1:
            raise CorePilotError("Missing or ambiguous core release metadata")
        values = re.findall(start + r"[ \t]*" + pattern + r"[ \t]*;[ \t]*(?://[^\r\n]*)?$", text)
        if len(values) != 1:
            raise CorePilotError("Core metadata not an exact stable literal release")
        result[key] = values[0]
    release, build_date = re.fullmatch(r"(\d+\.\d+\.\d+) \(Build: (\d{8})\)", result["release"]).groups()
    release_parts(release)
    return {"release": release, "versionBuild": result["version"], "branch": result["branch"],
            "buildDate": build_date, "maturity": result["maturity"]}


def control_record(release):
    if not isinstance(release, str):
        raise CorePilotError("Unapproved core release")
    matches = [row for row in CONTROL_RELEASES if row["release"] == release]
    if len(matches) != 1:
        raise CorePilotError("Unapproved core release")
    return matches[0]


def assess(raw, release, advisories=None):
    """Compare only the pinned public release bytes, not user-supplied version claims."""
    expected = control_record(release)
    observed = parse_metadata(raw)
    if (hashlib.sha256(raw).hexdigest() != expected["metadataSha256"]
            or any(observed[k] != expected[k] for k in ("release", "versionBuild", "buildDate", "branch"))):
        raise CorePilotError("Core release metadata digest or identity mismatch")
    candidate = release_parts(observed["release"])
    if advisories is None:
        advisories = load_advisories()
    findings = []
    unassessed = []
    branch = ".".join(str(part) for part in candidate[:2])
    for advisory in advisories:
        # A missing branch range means not assessed, not "unaffected".
        selected = advisory["ranges"].get(branch)
        if selected is None:
            unassessed.append(advisory["id"])
            continue
        first, last, fix = (release_parts(selected[key]) for key in ("firstAffected", "lastAffected", "fixed"))
        if (first[:2] != candidate[:2] or first[:2] != last[:2] or last[:2] != fix[:2]
                or not first <= last < fix):
            raise CorePilotError("Advisory sample range inconsistent")
        if first <= candidate <= last:
            findings.append({"id": advisory["id"], "aliases": advisory["aliases"],
                             "severity": advisory["severity"], "source": advisory["source"], **selected})
    return {"release": observed["release"], "coreBuild": observed["versionBuild"],
            "buildDate": observed["buildDate"], "branch": observed["branch"],
            "tag": expected["tag"], "upstreamRevision": expected["revision"],
            "metadataSha256": expected["metadataSha256"], "metadataPath": expected["metadataPath"], "metadataVerified": True,
            "deploymentVerified": False, "scope": "Official public release control",
            "sampleAdvisories": len(advisories), "assessedAdvisories": len(advisories) - len(unassessed),
            "matchedAdvisories": findings, "notAssessedAdvisoryIds": unassessed,
            "result": "Advisories matched in sample" if findings else "No match in sample"}


def retrieve(release, root):
    """Fourteen fixed public, immutable metadata URLs; no inherited credentials or redirects."""
    expected = control_record(release)
    url = RAW_ROOT + expected["revision"] + "/" + expected["metadataPath"]
    raw, _, code, metrics = capture(
        ["curl", "--disable", "--fail", "--silent", "--proto", "=https",
         "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15",
         "--max-filesize", str(MAX_METADATA), url],
        cwd=root, env={"PATH": os.defpath, "HOME": str(root)}, timeout=20,
        stdout_limit=MAX_METADATA)
    if code != 0 or not raw:
        raise CorePilotError("Public core metadata transfer unavailable")
    return raw, metrics


def run_controls(advisories):
    results = []
    with tempfile.TemporaryDirectory(prefix="moodle-core-public-control-") as directory:
        root = Path(directory)
        for row in CONTROL_RELEASES:
            raw, metrics = retrieve(row["release"], root)
            result = assess(raw, row["release"], advisories)
            result["transfer"] = metrics
            results.append(result)
    return results


def controls_pass(results):
    # Explicit expectations independent of the matching algorithm.
    expected = {
        "4.5.12": (["MSA-26-0032","MSA-26-0033","MSA-26-0034","MSA-26-0063","MSA-26-0066","MSA-26-0067","MSA-26-0068"], ["MSA-26-0037","MSA-26-0064","MSA-26-0065"]),
        "4.5.13": (["MSA-26-0063","MSA-26-0066","MSA-26-0067","MSA-26-0068"], ["MSA-26-0037","MSA-26-0064","MSA-26-0065"]),
        "5.1.5": (["MSA-26-0032","MSA-26-0033","MSA-26-0034","MSA-26-0037","MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "5.1.6": (["MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "5.2.1": (["MSA-26-0032","MSA-26-0033","MSA-26-0034","MSA-26-0037","MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "5.2.2": (["MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "4.5.16": (["MSA-26-0063","MSA-26-0066","MSA-26-0067","MSA-26-0068"], ["MSA-26-0037","MSA-26-0064","MSA-26-0065"]),
        "4.5.17": ([], ["MSA-26-0037","MSA-26-0064","MSA-26-0065"]),
        "5.1.9": (["MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "5.1.10": ([], []),
        "5.2.5": (["MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], []),
        "5.2.6": ([], []),
        "5.3.1": (["MSA-26-0063","MSA-26-0064","MSA-26-0065","MSA-26-0066","MSA-26-0067","MSA-26-0068"], ["MSA-26-0032","MSA-26-0033","MSA-26-0034","MSA-26-0037"]),
        "5.3.2": ([], ["MSA-26-0032","MSA-26-0033","MSA-26-0034","MSA-26-0037"]),
    }
    if len(results) != len(expected) or {row["release"] for row in results} != set(expected):
        return False
    return all(([item["id"] for item in row["matchedAdvisories"]], row["notAssessedAdvisoryIds"])
               == expected[row["release"]] for row in results)


def render(evidence):
    lines = ["# Moodle core advisory matching pilot", "",
             "**Control status:** " + evidence["status"],
             "**Overall assurance:** " + ASSESSMENT + ".", "",
             "Only fourteen approved upstream public Moodle release metadata files are read.",
             "No site, installed Moodle version, plugin dependencies or private data are assessed.",
             "The reviewed sample covers ten selected September and December advisories on the 4.5, 5.1, 5.2 and 5.3 release lines.",
             "No match in this sample is not evidence of security.", "",
             "Release catalogue: " + RELEASE_SOURCE, "Advisory archive: " + ADVISORY_SOURCE,
             "Recent advisory announcements: " + RECENT_ADVISORY_SOURCE,
             "Sample reviewed: " + REVIEWED_ON, ""]
    for result in evidence["controls"]:
        lines += ["- " + result["release"] + ": " + result["result"]
                  + " (" + str(len(result["matchedAdvisories"])) + " of "
                  + str(result["assessedAdvisories"]) + " assessed sample records; "
                  + str(len(result["notAssessedAdvisoryIds"])) + " not assessed)."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = {"schemaVersion": 3, "status": "Review required",
                "scope": "Fixed public Moodle 4.5, 5.1, 5.2 and 5.3 release controls only",
                "assessment": ASSESSMENT, "completeAdvisoryCoverage": False,
                "deploymentVerified": False, "sampleReviewedOn": REVIEWED_ON,
                "releaseSource": RELEASE_SOURCE, "advisorySource": ADVISORY_SOURCE,
                "recentAdvisorySource": RECENT_ADVISORY_SOURCE,
                "advisorySample": [], "approvedDispatchVerified": False,
                "controls": [], "temporaryFilesCleaned": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        approved_dispatch(os.environ)
        evidence["approvedDispatchVerified"] = True
        advisories = load_advisories()
        evidence["advisorySample"] = advisories
        evidence["controls"] = run_controls(advisories)
        evidence["temporaryFilesCleaned"] = True
        evidence["status"] = "Pass" if controls_pass(evidence["controls"]) else "Fail"
    except (CorePilotError, CaptureLimitError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        evidence["reason"] = "Public core metadata verification or matching unavailable"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    summary = render(evidence)
    args.output.with_name("moodle-core-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    if "reason" in evidence:
        print("Core pilot diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
