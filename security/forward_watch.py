"""Observe fixed public Moodle branch metadata; never acquire or execute new code."""
import datetime
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REFS = {503: "MOODLE_503_STABLE", 600: "main"}
HEX = re.compile(r"[a-f0-9]{40}")
ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 65536


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Unexpected redirect")


def fetch(branch):
    if branch not in REFS.values():
        raise ValueError("Unapproved branch")
    request = urllib.request.Request(
        "https://api.github.com/repos/moodle/moodle/branches/" + branch,
        headers={"Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "moodle-quality-framework-forward-watch"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized branch metadata")
    return json.loads(raw)


def monitor(registry, fetch_branch=fetch):
    if registry.get("schemaVersion") != 1 or not isinstance(registry.get("targets"), list):
        raise ValueError("Invalid target registry")
    targets = registry["targets"]
    if len(targets) != len(REFS) or {t["branch"] for t in targets} != set(REFS):
        raise ValueError("Unexpected targets")
    pins = {t["branch"]: t["revision"] for t in targets}
    if not all(isinstance(v, str) and HEX.fullmatch(v) for v in pins.values()):
        raise ValueError("Invalid reviewed revision")
    rows = []
    for branch, ref in REFS.items():
        row = {"branch": branch, "ref": ref, "reviewedRevision": pins[branch],
               "observedRevision": None, "status": "Check failed"}
        try:
            info = fetch_branch(ref)
            revision = info["commit"]["sha"]
            if info["name"] != ref or not isinstance(revision, str) or not HEX.fullmatch(revision):
                raise ValueError("Unexpected branch metadata")
            row["observedRevision"] = revision
            row["status"] = "No change detected" if revision == pins[branch] else "Review required"
        except Exception:
            # Never retain arbitrary upstream values, response bodies or error details.
            pass
        rows.append(row)
    return {"schemaVersion": 1, "checkedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "targets": rows, "automaticAdoption": False,
            "limitation": "Branch head metadata only; new revisions not downloaded or tested. No compatibility inference."}


def main():
    output = Path(sys.argv[1])
    registry = json.loads((ROOT / "security/forward_compatibility_targets.json").read_text())
    result = monitor(registry)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    lines = ["## Advisory Moodle upstream watch", ""]
    for row in result["targets"]:
        lines.append(f"- {row['branch']} ({row['ref']}): {row['status']}; reviewed {row['reviewedRevision']}; observed {row['observedRevision'] or 'unavailable'}")
    lines += ["", "Review changed revisions before proposing new pins. No new code acquired; compatibility not assessed."]
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return int(any(r["status"] == "Check failed" for r in result["targets"]))


if __name__ == "__main__":
    sys.exit(main())
