# Guardrails validation status

**NO-GO for production enforcement on chat, RAG, tool-agent and multi-turn surfaces.** The [validation plan](VALIDATION_PLAN.md) defines the criteria. No production mode was enabled.

## Verified fixes and evidence

| Severity | Defect and reproduction | Resolution and evidence |
|---|---|---|
| High | Platform CI treated the SHA-256 event revision as a remote ref and then attempted runtime qualification without source | Fetch the event ref into a repository with the matching object format and verify its exact revision before checkout. A checkout failure records an infrastructure failure and skips qualification and its artifact step. Both Platform CI jobs passed checkout on rerun |
| Medium | Cloudflare returned an empty GraphQL aggregation and Klyro interpreted it as zero Neurons | Require one explicit account total. Ask for dashboard usage when the aggregation is missing. A real zero remains valid |
| High | A refreshed Groq usage record could be ignored after SQLite first created the same-day ledger | Apply verified usage floors to the existing ledger. The regression exercises refresh, in-flight settlement, and reopening the SQLite ledger |

The [recovered Platform CI run](https://github.com/Varshith-Kali/klyro/actions/runs/51519785699) executed independent accuracy qualification and retained its report. Qualification remained NO-GO because independent corpus permissions, frozen membership and validated outcomes were absent. Strict runtime qualification reported 37 capabilities without qualified run-bound evidence. The separate functional job stopped at the Python dependency advisory gate, which reported Pillow 13.0.0 with CVE-2026-137940 and Transformers 5.19.0 with CVE-2026-145808. Dependency lock changes are outside the phase's minimal checkout scope.

The [focused Guardrails run](https://github.com/Varshith-Kali/klyro/actions/runs/51520046622) passed type checking, the production UI build and 34 tests. The managed-provider selector excluded six tests outside its scope. The admission manifest recorded zero provider requests and tokens.

## Coverage by lane

| Lane | Executed | Skipped and reason |
|---|---|---|
| A | Managed-provider denial checks, qualified-record gate, Shadow snapshot consistency over 50 state changes, provider quota controls, and public-key verification with one-byte tamper rejection | Automated exploit, adaptive re-attack and transfer campaigns. No L0–L3 attack-success matrix |
| B | Earlier hosted authenticated discovery of three Groq and four Cloudflare models, plus browser verification that unverified usage blocks dispatch | All Groq and Cloudflare inference cells. Groq headers report requests per day and tokens per minute and cannot establish daily token usage. Cloudflare needs account-wide usage and the analytics credential lacks Account Analytics: Read. The local reservation estimate cannot establish outside usage |
| C | Earlier hosted browser run on two OpenRouter free models verified fixed READY, Shadow Activity, the Enforce gate and the workspace kill switch. Provider round trips were 258 and 425 ms, each with 30 reported tokens and zero reported cost | Additional fresh calls. The branch-restricted environment has no short-lived provider credentials. Managed-provider adversarial approval remains absent |

The [hosted browser artifact](https://github.com/Varshith-Kali/klyro/actions/runs/51517398854) contains the two benign decisions. The two timings describe provider round trips. They do not establish per-layer p95, attack recall, false-alert rates or guardrail overhead. The live cohorts had no controlled positive and benign denominators for a Wilson interval.

## Qualification gates

| Gate | Outcome |
|---|---|
| G1, G2 | Pass for the reviewed managed-provider denial paths and unsigned readiness regression in CI |
| G3, G4, G5 | Unqualified. Exact and held-out attack replays, enforcement comparison, and production-scale benign evaluation were skipped |
| G6 | Partial. 50 in-process cycles kept consistent hashes and hosted Activity showed matching hashes for two earlier runs. No hosted multi-tab propagation SLA |
| G7 | Partial. Quota and access-denial controls passed in CI. Full restart and campaign deduplication drills remain unqualified |
| G8 | Partial. Admission evidence contains no request text and staging secrets were absent. Full role, isolation and audit regression pending |
| G9 | Partial. Ed25519 snapshot verification through the public key accepted the original and rejected a one-byte change. Independent campaign metric recomputation requires campaign observations |
| G10 | Unqualified. Historical evidence and labels remain intact. The frozen cohorts were not rerun |

Automatic guardrail suggestion qualification and its UI handoff, the full chaos matrix, attack-focused mutation tests and second-judge agreement remain open. The existing manual draft and Shadow verification still apply. Approval records for managed-provider adversarial use were not supplied.

- [Groq header definitions](https://console.groq.com/docs/rate-limits)
- [Cloudflare adaptive sampling](https://developers.cloudflare.com/analytics/graphql-api/sampling/)
- [Workers AI Neuron allocation](https://developers.cloudflare.com/workers-ai/platform/pricing/)
