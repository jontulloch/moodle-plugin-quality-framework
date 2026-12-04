# UX and accessibility

Target WCAG 2.2 AA: applicable criteria, normal text contrast 4.5:1, large text 3:1, keyboard access, visible/unobscured focus, accessible names, 200% text resizing and 320 CSS px reflow subject to exceptions. Review non-text contrast and target size where applicable. Run axe-core on representative states; manually test keyboard and NVDA/VoiceOver or equivalent. Automated scans do not establish conformance.

## Usability and cognitive load
Define representative roles/tasks and compare against existing workflow. Record sample size, completion rate, unassisted completion, errors, time, first-click success and SUS (0–100, not percentage). Suggested internal targets: 95% critical task completion, 90% unassisted, zero observed critical errors, 85% first-click success, SUS 80; report uncertainty and adapt to context. Use Paas 9-point mental effort or NASA-TLX according to instrument instructions; compare equivalent tasks, no universal pass threshold. Record backtracking, decisions, memory burden and help dependency.

## Heuristics and visual quality
Review Nielsen's ten heuristics: status visibility; real-world match; user control; consistency; error prevention; recognition over recall; flexibility; minimalist design; error recovery; help. Rate issues minor/major/critical with evidence. Prefer native Moodle UI, test representative mobile/tablet/desktop viewports, touch, zoom and supported browsers. Check Boost and licensed RemUI separately without distributing proprietary code. Review visual regressions manually. No hover-only actions.

## Performance and frugality
See [performance](PERFORMANCE_STANDARD.md) and [digital frugality](DIGITAL_FRUGALITY_STANDARD.md). Use [UX scorecard](../templates/UX_SCORECARD.md) and [usability test](../templates/USABILITY_TEST.md). Human testing is required for claims about real users.

References: [WCAG 2.2](https://www.w3.org/TR/WCAG22/), [Nielsen heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/), [NASA-TLX](https://humansystems.arc.nasa.gov/groups/TLX/), [Playwright accessibility testing](https://playwright.dev/docs/accessibility-testing).
