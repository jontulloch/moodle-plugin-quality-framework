"""Opt-in Moodle core release matching against a small reviewed advisory sample.

Only six immutable public release metadata files are accepted. This is not an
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
    }
]
# Only explicitly reviewed ranges on the three selected release lines are represented.
# Official Moodle Severity/Risk labels, not inferred CVSS ratings.
ADVISORIES = [
    {
        "id": "MSA-26-0032",
        "aliases": [
            "CVE-2026-102579"
        ],
        "severity": "Serious",
        "source": "https://moodle.org/mod/forum/discuss.php?d=482497",
        "ranges": {
            "4.5": {
                "firstAffected": "4.5.0",
                "lastAffected": "4.5.12",
                "fixed": "4.5.13"
            },
            "5.1": {
                "firstAffected": "5.1.0",
                "lastAffected": "5.1.5",
                "fixed": "5.1.6"
            },
            "5.2": {
                "firstAffected": "5.2.0",
                "lastAffected": "5.2.1",
                "fixed": "5.2.2"
            }
        }
    },
    {
        "id": "MSA-26-0033",
        "aliases": [
            "CVE-2026-102580"
        ],
        "severity": "Minor",
        "source": "https://moodle.org/mod/forum/discuss.php?d=482498",
        "ranges": {
            "4.5": {
                "firstAffected": "4.5.0",
                "lastAffected": "4.5.12",
                "fixed": "4.5.13"
            },
            "5.1": {
                "firstAffected": "5.1.0",
                "lastAffected": "5.1.5",
                "fixed": "5.1.6"
            },
            "5.2": {
                "firstAffected": "5.2.0",
                "lastAffected": "5.2.1",
                "fixed": "5.2.2"
            }
        }
    },
    {
        "id": "MSA-26-0034",
        "aliases": [
            "CVE-2026-102581"
        ],
        "severity": "Minor",
        "source": "https://moodle.org/security/index.php?o=3&p=3",
        "ranges": {
            "4.5": {
                "firstAffected": "4.5.0",
                "lastAffected": "4.5.12",
                "fixed": "4.5.13"
            },
            "5.1": {
                "firstAffected": "5.1.0",
                "lastAffected": "5.1.5",
                "fixed": "5.1.6"
            },
            "5.2": {
                "firstAffected": "5.2.0",
                "lastAffected": "5.2.1",
                "fixed": "5.2.2"
            }
        }
    },
    {
        "id": "MSA-26-0037",
        "aliases": [
            "CVE-2026-102584"
        ],
        "severity": "Minor",
        "source": "https://moodle.org/security/index.php?o=3&p=3",
        "ranges": {
            "5.1": {
                "firstAffected": "5.1.0",
                "lastAffected": "5.1.5",
                "fixed": "5.1.6"
            },
            "5.2": {
                "firstAffected": "5.2.0",
                "lastAffected": "5.2.1",
                "fixed": "5.2.2"
            }
        }
    }
]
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


def assess(raw, release):
    """Compare only the pinned public release bytes, not user-supplied version claims."""
    expected = control_record(release)
    observed = parse_metadata(raw)
    if (hashlib.sha256(raw).hexdigest() != expected["metadataSha256"]
            or any(observed[k] != expected[k] for k in ("release", "versionBuild", "buildDate", "branch"))):
        raise CorePilotError("Core release metadata digest or identity mismatch")
    candidate = release_parts(observed["release"])
    findings = []
    unassessed = []
    branch = ".".join(str(part) for part in candidate[:2])
    for advisory in ADVISORIES:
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
            "sampleAdvisories": len(ADVISORIES), "assessedAdvisories": len(ADVISORIES) - len(unassessed),
            "matchedAdvisories": findings, "notAssessedAdvisoryIds": unassessed,
            "result": "Advisories matched in sample" if findings else "No match in sample"}


def retrieve(release, root):
    """Six fixed public, immutable metadata URLs; no inherited credentials or redirects."""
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


def run_controls():
    results = []
    with tempfile.TemporaryDirectory(prefix="moodle-core-public-control-") as directory:
        root = Path(directory)
        for row in CONTROL_RELEASES:
            raw, metrics = retrieve(row["release"], root)
            result = assess(raw, row["release"])
            result["transfer"] = metrics
            results.append(result)
    return results


def controls_pass(results):
    # Explicit expectations independent of the matching algorithm.
    expected = {
        "4.5.12": (["MSA-26-0032", "MSA-26-0033", "MSA-26-0034"], ["MSA-26-0037"]),
        "4.5.13": ([], ["MSA-26-0037"]),
        "5.1.5": (["MSA-26-0032", "MSA-26-0033", "MSA-26-0034", "MSA-26-0037"], []),
        "5.1.6": ([], []),
        "5.2.1": (["MSA-26-0032", "MSA-26-0033", "MSA-26-0034", "MSA-26-0037"], []),
        "5.2.2": ([], []),
    }
    if len(results) != len(expected) or {row["release"] for row in results} != set(expected):
        return False
    return all(([item["id"] for item in row["matchedAdvisories"]], row["notAssessedAdvisoryIds"])
               == expected[row["release"]] for row in results)


def render(evidence):
    lines = ["# Moodle core advisory matching pilot", "",
             "**Control status:** " + evidence["status"],
             "**Overall assurance:** " + ASSESSMENT + ".", "",
             "Only six approved upstream public Moodle release metadata files are read.",
             "No site, installed Moodle version, plugin dependencies or private data are assessed.",
             "The reviewed sample covers four historical advisories on the 4.5, 5.1 and 5.2 release lines.",
             "No match in this sample is not evidence of security.", "",
             "Release catalogue: " + RELEASE_SOURCE, "Advisory archive: " + ADVISORY_SOURCE,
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
    evidence = {"schemaVersion": 2, "status": "Review required",
                "scope": "Fixed public Moodle 4.5, 5.1 and 5.2 release controls only",
                "assessment": ASSESSMENT, "completeAdvisoryCoverage": False,
                "deploymentVerified": False, "sampleReviewedOn": REVIEWED_ON,
                "releaseSource": RELEASE_SOURCE, "advisorySource": ADVISORY_SOURCE,
                "advisorySample": list(ADVISORIES), "approvedDispatchVerified": False,
                "controls": [], "temporaryFilesCleaned": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        approved_dispatch(os.environ)
        evidence["approvedDispatchVerified"] = True
        evidence["controls"] = run_controls()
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
