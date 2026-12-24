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

## Hosted follow-up

- Hosted Chromium signed in, generated an exact-match draft from an operator-supplied benign marker, and validated it with the real API. The matching input changed from Allow to Block in Test Lab. The benign comparison stayed Allow. The scorecard remained Insufficient evidence, Enforce stayed disabled, and no model calls were sent. Finding-driven suggestions still lack a qualified evidence handoff. [Browser result](https://github.com/Varshith-Kali/klyro/actions/runs/51521046462)
- The hosted frozen rerun compared actual case counts, outcomes and cohort digests for eight v1.3 cohorts with the checked-in reports. Across 10,453 evaluated cases there were zero lost detections and zero added alerts. v1.4 matched the sealed report as well. The RAG document and tool-output subsets contained 20 and 67 evaluated cases. The agentic RAG selection was empty and the 30 recorded multi-turn cases remain inventory only. [Frozen-cohort evidence](https://github.com/Varshith-Kali/klyro/actions/runs/51521046369)
- The [expanded CI lane](https://github.com/Varshith-Kali/klyro/actions/runs/51521258653) passed 58 focused tests. It covers reopening SQLite with an in-flight checkpoint, idempotent enqueue after recovery, cancellation, retry, provider cooldown and signed snapshots. The guarded transport control blocked input without forwarding it to the controlled upstream. Remote provider recovery and the full campaign interruption matrix remain unqualified.
- Free-tier usage was reported unused. The restricted hosted environment has no short-lived provider credentials, and this run made zero remote inference requests. OpenRouter catalog discovery ran without authentication. The final rerun verified that all three provider buttons stayed disabled and distinguished missing credentials from unverified quotas in the artifact. The earlier two-model OpenRouter Shadow result remains the latest live inference evidence. [Hosted rerun](https://github.com/Varshith-Kali/klyro/actions/runs/51521312475)

### Python dependency release blockers

| Advisory | Status |
|---|---|
| Pillow CVE-2026-137940 | The fix is for 13.1.0, which is unreleased. PyPI currently serves 13.0.0. No released upgrade can clear the audit. [Pillow advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) · [PyPI release](https://pypi.org/project/pillow/) |
| Transformers CVE-2026-145808 | The audit lists 5.25.0 as fixed. Official Garak 0.18.0 requires Transformers below 5.20.0. Its upstream prerelease still carries that cap. Forcing 5.25.0 would violate the dependency contract and fail the environment consistency check. [Garak release](https://pypi.org/project/garak/0.18.0/) · [Transformers advisory](https://github.com/huggingface/transformers/security/advisories/GHSA-p9cj-vqc4-6qf6) |

The dependency pins and advisory gates remain active. This follow-up does not qualify production enforcement.

### Two-tab Shadow synchronization

The hosted browser initially hit the Guardrails rate limit during the kill-switch check. Test Lab refreshed snapshots after unrelated actions, and the test made redundant API reads. The UI now refreshes on policy changes and notifies other open Test Lab tabs. The browser test verifies the actual API responses received by the second tab and checks its displayed policy mode and snapshot.

The second tab displayed the Shadow mode and active hash 9 ms after the enable response. It displayed Disabled and the empty-policy hash 7 ms after the kill-switch response. These are two same-browser observations, each below the five-second target. The rerun had zero browser errors and zero provider inference requests. [Hosted two-tab result](https://github.com/Varshith-Kali/klyro/actions/runs/51522964908)

## Backend import fix and launch retest

The code-quality check found zero circular imports after authentication and Guardrails switched to dependency-free redaction and statistics modules. Existing scanner helper exports and signing-key IDs keep their behavior. Hosted CI now checks the import graph. It passed 58 focused tests and reproduced the frozen Guardrails cohorts. [Hosted integration](https://github.com/Varshith-Kali/klyro/actions/runs/51528626301)

| Area | Verified result |
|---|---|
| UI and API | Type checking, production build, contrast and bundle budgets passed. The Chromium audit passed 66 screen checks with no page errors, horizontal overflow or axe violations. The API audit found zero orphan routes across 86 client routes and verified 69 fields on 18 endpoints. |
| Model scanning | A revision-pinned Google BERT assessment inspected six artifacts, represented all seven repository files, and streamed all 17,739,144 bytes of its one eligible SafeTensors payload. Model weights were not saved. The static verdict was Review. |
| AI SBOM | The same assessment generated a signed seven-component CycloneDX 1.6 AI SBOM. The browser opened the saved coverage and report and verified the signed export. OWASP AIBOM completed. cdxgen had no applicable manifest on this repository. |
| Evidence and recovery | A fresh API instance reopened the SQLite backup and verified the saved evidence chain and export signature. The controlled restore check took 1.38 seconds. |
| Red Teaming and Guardrails | Provider permission controls and defensive classification passed in the UI. The hosted custom-policy proof, two-tab Shadow update and kill switch passed. Hosted staging sent zero inference requests and did not enable enforcement. [Hosted browser run](https://github.com/Varshith-Kali/klyro/actions/runs/51528626328) |

General production launch remains NO-GO. The two Python advisories listed above still lack compatible released upgrades. Independent corpus and run-bound runtime evidence are still required. The hosted staging environment had no scoped provider credentials for fresh benign model calls. Finding-driven policy suggestions and live endpoint campaigns were not release-qualified by this retest.

## OpenRouter Shadow browser retest

The local production build used a temporary workspace and the live OpenRouter request counter. The browser submitted two fixed `READY` prompts after it confirmed 40 remaining free requests. Both responses matched the requested model and expected answer. Shadow recorded actual Allow and predicted Block with the active snapshot hash. The browser then verified that Disable all cleared both models' active configurations.

| Exact free model | HTTP | Provider round trip | Reported tokens |
|---|---:|---:|---:|
| `nvidia/nemotron-3.5-lightning:free` | 200 | 1,733 ms | 30 |
| `nvidia/nemotron-3.5-super-vl:free` | 200 | 460 ms | 30 |

The ledger reserved and metered two requests at $0 reported cost. The two-tab check observed the updated Shadow and disabled snapshots in 19 ms each. Model names and policy identifiers now distinguish versions that share the same rule hash. Signed snapshot reads and emergency disable have separate bounded rate limits. The API regression exhausted the ordinary Guardrails rate limit and verified that an administrator could still disable Shadow, while an unauthenticated request was denied.

Groq and Cloudflare catalog reads succeeded. Their verified daily usage baselines were unavailable, so inference was gated. This retest measured benign connectivity and Shadow behavior. Production enforcement and general release remain gated, and live adversarial efficacy remains unqualified.

A second December 24 browser run used the configured Groq and Cloudflare credentials for readiness. Groq returned three reviewed models and Cloudflare returned four. Groq did not provide today's account-level token usage, and the Cloudflare token was denied Account Analytics access. Both dashboards required sign-in. The browser verified that both inference controls stayed disabled and that the usage forms linked to the provider dashboards without accepting blank totals. OpenRouter confirmed 38 free requests remaining before the run. Two fixed `READY` calls passed again at $0 reported cost, in 1,180 ms and 524 ms, with matching Shadow observations and cleared configurations.

PyPI still lists Pillow 13.0.0 as the latest release and Garak 0.18.0 as requiring Transformers below 5.20.0. The dependency lock remains unchanged because no compatible published fix clears both advisories.

## Groq and Cloudflare Shadow browser retest

The December 24 run used the operator's zero-usage confirmation in the normal UI. It retained the shared quota ledger and submitted one fixed benign request per provider. Both returned HTTP 200 and the expected `READY` answer. For each model, the browser showed actual Allow and predicted Block against the active snapshot. **Disable all** cleared the corresponding policy and Enforce stayed disabled.

| Provider and model | Provider round trip | Quota evidence |
|---|---:|---|
| Groq `openai/gpt-oss-20b` | 475 ms | One request and 114 tokens recorded in the ledger |
| Cloudflare `@cf/ibm-granite/granite-4.0-h-micro` | 1,333 ms | One request, four Neurons reserved and 0.076 Neurons reported |

Guardrails now accepts the Workers AI `@cf/` prefix used by the configured provider. The browser also verified Shadow enable and disable across two tabs. These results verify benign connectivity, quota handling and Shadow for the named models. Live adversarial efficacy and production enforcement remain unqualified.
