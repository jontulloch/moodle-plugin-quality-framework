# Quality framework

Apply throughout planning, implementation, PR review, release and maintenance. Scale requirements to risk; assessment writes, anonymity, personal data and external AI require heightened review.

| Area | Standard |
|---|---|
| Architecture and academic integrity | [Architecture](ARCHITECTURE_STANDARD.md) |
| Security | [Security](SECURITY_STANDARD.md) |
| Privacy | [Privacy](PRIVACY_STANDARD.md) |
| Automated testing | [Testing](TESTING_STANDARD.md) |
| Accessibility and UX | [UX](UX_ACCESSIBILITY_STANDARD.md) |
| Digital frugality | [Frugality](DIGITAL_FRUGALITY_STANDARD.md) |
| Performance and scalability | [Performance](PERFORMANCE_STANDARD.md) |
| Mobile and version compatibility | [Compatibility](COMPATIBILITY_STANDARD.md) |
| Documentation, repository and release | [Release](RELEASE_STANDARD.md) |

## Evidence and gates
Record each applicable criterion as Pass, Partial, Fail, Untested or N/A (with rationale). Include commit, environment, method, result and evidence location. Missing evidence is Untested, not Pass. Mandatory gates: syntax, agreed coding standards, relevant functional/security/privacy regressions and agreed accessibility regressions. Critical security, data loss, grading integrity or access failures block release. Advisory: complexity, resource budgets, upcoming Moodle compatibility and visual changes. Human release review covers residual risks, assistive technology, usability, data protection and institutional approval as applicable. Document owner, rationale and expiry of permitted exceptions; never waive a critical defect merely to publish.

Target Privacy friendly and Automated testing support awards; Early bird when applicable, mobile app support for useful student-facing integrations. Reviewers' choice is discretionary. Verify current eligibility; no award is guaranteed.
