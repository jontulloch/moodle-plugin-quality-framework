"""Summarise fixed checkpoints from existing disposable browser fault probes."""
import json
import os
import re
import sys
from pathlib import Path

from dynamic_runtime import load_runtime

PROBES = (
    "missing-key", "wrong-method", "late-key", "file-owner", "file-group", "feedback-release",
)
MAX_BYTES = 4096


def extract(raw):
    allowed = {f"{event}:{probe}" for probe in PROBES for event in ("detected", "restored")}
    events = []
    valid = raw is not None and len(raw) <= MAX_BYTES
    if valid:
        try:
            events = raw.decode("ascii").splitlines()
            valid = all(event in allowed for event in events) and len(events) == len(set(events))
            for probe in PROBES:
                detected, restored = f"detected:{probe}", f"restored:{probe}"
                if restored in events and (detected not in events or events.index(restored) < events.index(detected)):
                    valid = False
        except UnicodeError:
            valid = False
    results = []
    for probe in PROBES:
        detected = valid and f"detected:{probe}" in events
        restored = valid and f"restored:{probe}" in events
        if detected and restored:
            status = "Pass"
        elif detected:
            status = "Partial"
        else:
            status = "Untested"
        results.append({"probeId": probe, "status": status,
                        "detected": bool(detected), "restoredControlPassed": bool(restored)})
    return results


def main():
    journal, output, moodle = sys.argv[1:]
    revision = os.environ["GITHUB_SHA"]
    run = os.environ["GITHUB_RUN_ID"]
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if not all(re.fullmatch(r"[a-f0-9]{40}", v) for v in (revision, moodle)):
        raise ValueError("Invalid revision")
    if not re.fullmatch(r"[1-9][0-9]*", run) or attempt < 1:
        raise ValueError("Invalid run provenance")
    path = Path(journal)
    raw = path.read_bytes() if path.is_file() and path.stat().st_size <= MAX_BYTES else None
    result = {
        "schemaVersion": 1, "component": "local_qualitytest", "scope": "synthetic-pilot",
        "kind": "controlled-browser-probes", "testedRevision": revision, "runId": run,
        "runAttempt": attempt,
        "environment": {"runner": "playwright", "php": "8.3", "database": "mariadb",
                        "moodleRevision": moodle},
        "runtime": load_runtime(),
        "results": extract(raw),
    }
    Path(output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Controlled browser probe evidence counts:", json.dumps({
        status: sum(r["status"] == status for r in result["results"])
        for status in ("Pass", "Partial", "Untested")
    }))


if __name__ == "__main__":
    main()
