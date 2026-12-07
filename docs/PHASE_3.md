# Phase 3: UX quality pilot

The first increment tests a standalone synthetic feedback interface, served on loopback only. It is not an installed Moodle page; this isolates browser tooling and avoids modifying the validated PHP fixture. The next increment must exercise real Moodle pages with synthetic users, using the public web root, before reusable plugin adoption.

## Initial automated checks
- axe-core WCAG 2.x A/AA tags in initial and filtered states at 320, 390, 768 and 1280 CSS px.
- Horizontal overflow, keyboard focus and task completion.
- Resource timing entry counts and decoded body size, with illustrative fixture-specific budgets. These are not wire bytes or complete network request counts. Scripted keyboard actions are not observed human effort.
- Screenshots, JSON results, failure traces and summary.
- Controlled negative probes for missing accessible name, horizontal overflow and excess resource bytes. Check intended defect, not an arbitrary failure.

## Acceptance and remaining work
Verify all jobs and actual probe results. Direct npm versions are pinned; resolve and review the generated lockfile, commit it and use npm ci before final acceptance. Screenshots are evidence only until reviewed baselines and comparison gates exist. Add real Moodle browser journeys, visual regression, Lighthouse lab diagnostics and baseline-relative resource budgets. No field INP or 75th-percentile performance claim from lab tests. Human WCAG review, screen reader testing, SUS, Paas/NASA-TLX, heuristic review and institutional approval remain manual. No production data or proprietary theme code.

Phase 2 evidence: https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/47329539625 (six jobs passed; PHPUnit deprecations remain).

## Increment 3.2
Added an authenticated read-only synthetic feedback page in the Moodle fixture and a separate disposable Boost/MariaDB browser job. Guest denial, four viewport widths, keyboard filtering, scoped axe scans and controlled defects are tested. Page-wide overflow is recorded separately for theme review. Each job now creates a portable HTML summary and a detailed Playwright HTML report with attachments. Extract the artifact and open quality-report.html; keep its report folders alongside it. Reports are per job, not yet a consolidated release report. Visual screenshots are evidence only, pending baseline approval; no comparison gate yet. Dependency lockfile review and Lighthouse remain outstanding. Runtime results pending.

## Increment 3.3: visual comparison and lab performance
Visual candidates at four widths, comparison against explicitly committed approved baselines, controlled pixel-change probe and provisional 0.5% threshold. Until approved, visual status is Untested. Lighthouse runs with the synthetic student session in a separate local Chromium process; records lab LCP, CLS, FCP, TBT and performance score. No field INP claims. Resource measurements compare three fresh contexts for dashboard and plugin; this is descriptive only, not an equivalent baseline or causal overhead estimate. HTML report links to candidate images, diff and Lighthouse evidence. Runtime verification pending. Release-wide technical consolidation, dependency lockfile, equivalent control page and budget gates remain outstanding.

## Consolidated pilot increment
One parent workflow calls the three existing pilot workflows and produces an always-run consolidated HTML artifact from same-run evidence. Missing evidence remains Untested; workflow aggregate outcomes are not individual check certification. Open index.html after extracting the artifact. The matched control is the same authenticated Moodle page and shell with fixture content omitted. Median paired resource differences and single-run Lighthouse metrics use provisional configurable fixture budgets. No baseline images approved yet. Dependency lockfile review, reusable cross-repository UX onboarding and release attachment remain outstanding.

## Phase 3A.1: enhanced accessibility inspection
Scan three real Moodle feedback states at plugin and full-page scope, with separate advisory best-practice scans. Plugin WCAG violations fail CI; whole-page violations require triage and are reported Partial rather than silently ignored or attributed to the plugin. Incomplete axe rules require review. Controlled probes for unnamed buttons, missing image alternatives and insufficient contrast verify detection independently of normal findings. Aggregate rule tags into initial WCAG criterion evidence, never criterion conformance. The complete WCAG inventory, manual evidence, Moodle-native Behat, other roles, dynamic states, accessible journeys and visual accessibility tests are later increments. Runtime verification pending.


## Phase 3A.2: accessible interactions
A separate authenticated Moodle fixture exercises native disclosure and dialogue, keyboard navigation in both directions, Escape and focus restoration, validation with associated error text, live status semantics, and selected accessible names/roles. Shared helpers perform bounded Tab traversal, focus checks and sampled hit-testing for focus exposure at 320/1280px. ARIA snapshots are captured for review, not automatically approved. Open-dialogue axe violations fail CI. Three deliberate probes verify detection of trapped focus, covered focus and missing live-region semantics. Normal and negative evidence is reported separately with relevant WCAG criterion references, not conformance claims. Actual screen reader speech, focus indicator appearance, general keyboard trap coverage, other roles, custom menus, approved ARIA baseline comparisons and Behat remain outstanding. Synthetic note is not stored. Existing feedback fixture and visual candidates are unchanged. CI verification pending.


## Phase 3A.3: visual accessibility
Seven normal scenarios cover CSS-simulated 200% text enlargement, 320 CSS pixel reflow, WCAG text spacing overrides, forced colours, reduced motion, focus style changes/exposure and selected 24px button targets. Task completion and scoped layout checks are gated; page-wide overflow is recorded but not attributed. Three controlled faults exercise overflow, clipping and undersized target detection. Screenshots and measured JSON are retained, linked in the plain-English consolidated report. Actual browser zoom, comprehensive clipping detection, perceptible focus indicators, forced-colour contrast, all motion effects, target spacing exceptions and human review remain outstanding. Existing feedback performance and visual reference candidates are unchanged. No new dependencies. CI verification pending.
