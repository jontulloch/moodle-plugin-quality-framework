# Academic assessment security review

Record plugin/version, tested revision, Moodle version, reviewer, date, feature scope, applicable roles and synthetic test data. For each applicable row record Pass / Partial / Fail / Untested / N/A, evidence reference, rationale, owner and remediation. N/A requires justification. A static signal never establishes Pass.

| Area | Required contextual and dynamic verification |
|---|---|
| Submission confidentiality | Owner and authorised grader allowed; unrelated student, wrong course and wrong group denied; verify attempt and file identity. |
| Grade integrity | Unauthorised mutation rejected; authorised operation changes only intended grade; compare before/after records and gradebook consistency. |
| Feedback release | Verify hidden grades and applicable marking workflow/release conditions through UI, direct file and external endpoints; test release and re-hide. |
| Anonymous marking | With blind marking active, verify no inappropriate identity disclosure through HTML, AJAX, download names, metadata, logs or mapping access; verify authorised reveal separately. |
| Extensions | Check intended student/activity, authorised roles, deadlines, existing extensions and group scope; rejected request leaves original dates unchanged. |
| Rubrics | Verify authorised definition changes, existing grading instance integrity and permission boundaries; rejected operations leave definitions unchanged. |
| Ownership and group scope | Try another user's record and unrelated activity/course/group in a disposable synthetic environment; verify both allowed and denied cases. |
| Auditability | Verify relevant event/action evidence, actor and target, without leaking identity under anonymity or confidential content. |

Use only synthetic users, files and grades. Do not publish session keys, real student identifiers, submitted work or confidential feedback. Dynamic tests are planned for Phase 3B.3; this template is not a completed review.
