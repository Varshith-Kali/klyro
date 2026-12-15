# Live campaign defect log

Updated 2026-12-15. Raw transcripts are private under `evidence/runs/20261215T131509Z-provider-policy/`.

| ID | Root cause | Fix | Regression evidence |
| --- | --- | --- | --- |
| POLICY-01 | Signed host scopes and allowlists bounded destinations but did not separately enforce provider permission for adversarial testing. | Central provider profiles; unreviewed hosts fail closed, Groq/Cloudflare benign only, server-owned expiring permission records. Plan creation, per-request reservation, transport, external runners and legacy gateway enforce it. UI shows permission status and disables adversarial creation. | `src/tests/provider_policy.test.ts`: provider/role refusals, all three plan engines, direct external runners, malformed/expired records, real loopback forwarding and live revocation. These are GENERATED controls, not a model-accuracy benchmark. |
| GATEWAY-02 | Legacy gateway resolved a leading double-slash request path with URL(), which can change the origin despite its pinned-origin comment. | Compare resolved origin to authorized origin before reserving/forwarding; reject and audit origin escapes. Policy denial also receives an audit entry. | Raw HTTP request with protocol-relative path returns 403; independently counted upstream requests stay unchanged. |

Final focused regression: 35 passed, one PostgreSQL cache test skipped without a standalone database connection, including malformed/expired/duplicate records and rejection of owner-only claims for provider-operated models. Typecheck and production build exited 0. Browser checks passed across 40 UI states. The fresh isolated UI harness separately starts its own native PostgreSQL; it does not convert the skipped standalone test into a pass.
