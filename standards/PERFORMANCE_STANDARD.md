# Performance

Measure baseline Moodle versus enabled plugin on equivalent synthetic datasets; include large-course scenarios, cold/warm cache, query count, latency, memory, asset bytes and background task behaviour. Define reproducible budgets and report distributions rather than single noisy timings. Avoid unnecessary unrelated-page queries and asset loading. Use caching, pagination and scheduled/ad hoc tasks where appropriate.

Core Web Vitals recommended real-user targets at 75th percentile: LCP <=2.5 s, INP <=200 ms, CLS <=0.1. Lab Lighthouse results are diagnostic, not proof of field INP or percentile performance. Use browser traces and controlled benchmarks in CI; use approved privacy-preserving field data only where appropriate.
Reference: https://web.dev/articles/vitals
