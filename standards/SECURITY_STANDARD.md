# Security

Threat-model entry points, actors, assets, trust boundaries and failure modes. Require authentication, appropriate context and capability checks on server-side requests; protect mutations with sesskey/POST where appropriate. Validate input and file contents/limits, parameterise DB queries, escape output in context, prevent unsafe redirects and path traversal. Use Moodle file APIs and private storage. Enforce least privilege, deny cross-course access and preserve anonymity. For AI, treat uploaded content as untrusted and validate structured outputs; minimise outbound data and require approval for consequential changes.

CI: read-only permissions by default, pin third-party actions to reviewed immutable SHAs, never expose secrets to untrusted PR code, isolate release writes, scan dependencies and supported languages with appropriate tools. Review findings rather than treating scanner absence as safety. Block critical exploitable issues. Document vulnerability reporting and remediation.
Evidence: threat model, negative tests, scanner outputs and reviewed exceptions.
