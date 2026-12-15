# Moodle Plugin Quality Framework

Reusable, evidence-based quality assurance for Moodle plugin development. Phase 1 establishes standards and templates; Phase 2 introduces reusable CI; see [pilot instructions](docs/PHASE_2.md). Phase 3 includes synthetic browser, accessibility, performance and security pilots. See the [dynamic security milestone review](docs/PHASE_3B_3_MILESTONE.md) for verified scope and remaining work. Packaging and portfolio adoption remain subsequent phases.

## Start here

1. Read the [quality framework](standards/QUALITY_FRAMEWORK.md).
2. Copy [AGENTS.md](templates/AGENTS.md), [quality checklist](templates/QUALITY_CHECKLIST.md) and [PR template](templates/PULL_REQUEST_TEMPLATE.md) into a plugin repository. Pin the framework revision you adopt.
3. Define supported Moodle/PHP/database versions, critical tasks, risks and performance budgets.
4. Record evidence on each PR and use the [release checklist](templates/RELEASE_CHECKLIST.md) before publication.

## Standards
- [Architecture](standards/ARCHITECTURE_STANDARD.md)
- [Security](standards/SECURITY_STANDARD.md)
- [Privacy](standards/PRIVACY_STANDARD.md)
- [Testing](standards/TESTING_STANDARD.md)
- [UX and accessibility](standards/UX_ACCESSIBILITY_STANDARD.md)
- [Digital frugality](standards/DIGITAL_FRUGALITY_STANDARD.md)
- [Performance](standards/PERFORMANCE_STANDARD.md)
- [Compatibility](standards/COMPATIBILITY_STANDARD.md)
- [Release](standards/RELEASE_STANDARD.md)

## Roadmap
1. Standards and templates.
2. Reusable Moodle CI and dependency/privacy checks (pilot established).
3. Browser accessibility, performance, visual regression and security pilots; remaining security workstreams tracked in the [security architecture](docs/PHASE_3B_SECURITY_ARCHITECTURE.md).
4. Verified installation packaging and release automation.
5. Incremental portfolio adoption and scheduled compatibility checks.

Not a certification scheme or a Moodle plugin. No claims of GDPR/WCAG compliance or Marketplace awards are made by adopting this framework. Use synthetic data in public CI. GPL-3.0; see LICENSE.
