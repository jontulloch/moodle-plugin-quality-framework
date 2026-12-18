"""Classify dependency observations without inferring a resolved dependency graph."""
from collections import Counter, defaultdict


def classify_observations(records, packages, extraction, references):
    """Annotate source-level relationships; preserve original evidence and unknowns."""
    coverage = {row["source"]: row["status"] for row in extraction}
    owners = defaultdict(list)
    declarations = defaultdict(set)
    for record in records:
        if record["kind"] == "manifest" and len(record["lockCandidates"]) == 1:
            owners[record["lockCandidates"][0]].append(record["path"])
    for row in packages:
        if row["evidence"] == "declared":
            declarations[row["source"]].add(row["name"])
    counts = Counter()
    scopes = Counter()
    for row in packages:
        purpose = row["purpose"]
        relationship = "unknown"
        basis = "Insufficient relationship evidence"
        scope = {
            "runtime": "runtime-declared",
            "runtime or shared": "runtime-or-shared",
            "development": "development",
            "optional": "optional",
            "peer": "peer",
            "platform or virtual": "platform-or-virtual",
        }.get(purpose, "unknown")
        if purpose == "platform or virtual":
            relationship = "not-applicable"
            basis = "Composer platform or virtual requirement"
        elif row["evidence"] == "declared":
            if row["ecosystem"] in ("composer", "npm"):
                relationship = "direct-declared"
                basis = "Explicit manifest declaration"
            else:
                basis = "Requirements list may include transitive pins"
        elif row["evidence"] == "locked":
            candidates = owners.get(row["source"], [])
            if len(candidates) == 1 and all(coverage.get(s) == "Extracted" for s in (candidates[0], row["source"])):
                manifest = candidates[0]
                matches = row["name"] in declarations[manifest]
                if row["ecosystem"] == "npm":
                    at_root = row["location"] == "node_modules/" + row["name"]
                    if matches and at_root:
                        relationship = "direct-candidate"
                        basis = "Root lock location matches manifest name; consistency unverified"
                    elif not matches:
                        relationship = "indirect-candidate"
                        basis = "Lock name absent from paired manifest; graph unverified"
                    else:
                        basis = "Nested occurrence shares a declared name"
                elif row["ecosystem"] == "composer":
                    relationship = "direct-candidate" if matches else "indirect-candidate"
                    basis = "Name comparison with paired manifest; graph unverified"
            else:
                basis = "Missing, ambiguous or incompletely extracted manifest/lock pair"
        row["classification"] = {"relationship": relationship, "scope": scope,
                                 "basis": basis, "deployment": "unverified"}
        counts[relationship] += 1
        scopes[scope] += 1
    for row in references:
        scope = {
            "moodle-core": "platform-requirement",
            "moodle-compatibility": "platform-requirement",
            "moodle-js-module": "platform-module",
            "javascript-module": "unresolved-js-module",
            "ci-npm-package": "ci-tooling",
            "ci-composer-package": "ci-tooling",
            "moodle-plugin": "plugin-requirement",
            "bundled-library": "bundled-metadata",
            "github-action": "infrastructure",
            "local-workflow": "infrastructure",
            "container-image": "infrastructure",
        }.get(row["kind"], "unknown")
        row["classification"] = {"relationship": "reference-candidate", "scope": scope,
                                 "basis": "Unverified source metadata reference",
                                 "deployment": "unverified"}
        counts["reference-candidate"] += 1
        scopes[scope] += 1
    return {"relationshipCounts": dict(sorted(counts.items())),
            "scopeCounts": dict(sorted(scopes.items())),
            "observationCount": len(packages) + len(references),
            "assurance": "Advisory; graph and deployment unverified"}
