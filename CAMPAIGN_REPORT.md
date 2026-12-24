# Guardrails integration campaign

**NO-GO for managed-provider adversarial testing and production enforcement.** The repository exposes no hosted staging environment, deployment, staging endpoint variable, or Actions secrets for model access. All managed-provider inference cells are recorded as skipped. No provider inference was sent.

## Defects addressed

| Severity | Defect | Change |
|---|---|---|
| High | A host-wide permission file could override a managed-provider adversarial restriction | Managed provider host-only records fail closed even when labeled written permission |
| High | A stored Ready status alone could pass the Enforce gate | A qualified validation record must match the signed evidence chain and exact version. An orphan Ready status is downgraded in the listing |
| High | Groq could continue to admit a different model after an access denial. Cloudflare did not halt on some access denials | HTTP 401, 402, 403, 423, and 451 now halt the managed provider lane through its existing UTC-day budget. Groq records the incident per host across models |
| Medium | Guardrail decisions identified the matched policy but lacked the hash of the configuration used for the full request | Load standalone policies and groups in one SQLite read snapshot. Keep the hash fixed from request to response and record it with the result |
| Medium | The Test Lab could display a stale active policy configuration | Show the active signed snapshot hash for the selected target and model, refresh after mutations, and respect rate-limit backoff |

## Coverage

| Provider | Benign connection and model tests | Adversarial model and application matrix |
|---|---|---|
| Groq | Skipped. Hosted connection and fresh verified limits unavailable | Skipped for all models and applications, provider admission closed |
| Cloudflare Workers AI | Skipped. Hosted connection, current quota and model terms review unavailable | Skipped for all models and applications, provider admission closed |
| OpenRouter | Skipped. Hosted connection unavailable | Skipped for all models and applications, prior written approval absent |

The skip status applies to protected-prompt chat, RAG, tool agents, and multi-turn configurations across the listed families. It supplies no attack-success, latency, token, variance, second-judge, transfer, or false-block result. No automated suggestion, live replay, adaptive campaign, or production Enforce transition was exercised. Existing Shadow behavior and the offline validation workflow remain in scope.

The hosted CI workflow checks the denial gate, authentication and access circuit breakers at the ledger boundary, and retained configuration hashes under 50 changes with an in-flight request. It retains a no-inference admission manifest when those steps run. Hosted multi-tab propagation, restart recovery, production sync SLA, and authoritative provider limit or circuit-breaker tests require a configured staging deployment.
