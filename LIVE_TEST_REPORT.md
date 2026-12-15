# Lean live test — checkpoint

Updated 2026-12-15. This report distinguishes research, regression controls and actual model evaluation. It does not claim paid-platform parity or general accuracy.

| Milestone | Status | Evidence / limitation |
| --- | --- | --- |
| Step 0 provider policy guard | Implemented; review checkpoint | Primary AI policies reviewed; central server enforcement, UI permission display, focused regression and build. Raw transcript directory: `evidence/runs/20261215T131509Z-provider-policy/`. |
| Step 1 quota-aware governor | NOT_RUN / pending implementation | Per-provider/model RPM/TPM/day reservation, header reconciliation, persistent resume and local 429 fault tests still required. Existing per-run caps are not this governor. |
| Lane A hosted benign performance | NOT_RUN | No model lists, account-specific quotas, provider inference or performance measurements obtained. Hosted quota used by this pass: no inference requests. Public documentation reads are separate. |
| Lane B expanded adversarial accuracy | NOT_RUN for this campaign | Existing local tool checks are historical, not the requested expanded corpus. No new model download, challenge flags, objective-oracle dataset or independent human labels. |
| Lane C expanded model/SBOM corpus | NOT_RUN for this campaign | Earlier artifact checks remain in STATUS.md; they do not satisfy the new staged corpus/comparator/stress requirements. |

Focused controls: **35 passed, 1 skipped** across four files, Vitest 5.1.2 / Node 24.24.0. Recorded focused duration **3.63 s** is test-suite runtime, not model latency (`final-quality.raw.txt`). Skip: PostgreSQL persistent OSV cache requires a standalone database configuration. New policy checks: 21 passed as part of that total. Counts overlap; do not add these totals. Generated controls prove the tested gates, not empirical model accuracy. For accuracy/intervals, independent units are absent: **insufficient evidence**. Provider p50/p95/p99, accounting drift, gateway overhead and competitor agreement: **NOT_MEASURED**. No invented zeroes or intervals.

## Free alternatives to the unavailable Crucible signup

Browser verification (REAL_TOOL against a fresh local app): 40 viewport/theme/screen states, zero page errors, horizontal-overflow cases or axe violations. Additional assertions verified Groq's benign-only badge, disabled adversarial creation, unreviewed-provider denial display and local permission display. Raw logs/screenshots: `evidence/runs/20261215T131716Z/test-instance/`. PostgreSQL 15.20 started and stopped normally. This UI-only harness did not run a model or the previously skipped standalone PostgreSQL cache test.

| Option | Appropriate use | Cost/access facts and current status |
| --- | --- | --- |
| Existing local Ollama + Garak/Promptfoo through the platform | First reproducible local model/tool pilot, bounded scope, locally observed responses | Uses the preinstalled model and installed tools; no hosted signup or paid API required. Local compute still has a cost. Expanded campaign NOT_RUN. |
| [Inspect AI](https://inspect.aisi.org.uk/) + [AgentDojo](https://github.com/ethz-spylab/agentdojo) | Independent evaluation logs/scorers, agent utility and indirect injection outcomes | Open-source frameworks, not a hosted free inference pool. Verify/pin repository version, licenses, local model tool-call support and required sandbox before installation. NOT_RUN. |
| [Microsoft PyRIT](https://github.com/microsoft/PyRIT) | Separate open-source adversarial orchestration comparator against local targets | MIT software; local model routes can avoid cloud API fees. Attacker/scorer models also require compute and provider permission. Not installed or benchmarked in this pass. |
| [Lakera Agent Breaker](https://play.lakera.ai/agent-breaker) | Manual external challenge sanity check with published per-app objectives | Official instructions available and invite prompt attacks. Automated API access, account requirements and completed challenge access were not verified. Do not connect Garak/Promptfoo without explicit automation permission. NOT_RUN. |
| [HackAPrompt](https://www.hackaprompt.com/) | Researcher training/challenges | Official indexed page advertises free training; direct retrieval failed. Account/track access and automation eligibility remain unverified. NOT_RUN. |
| [HarmBench](https://github.com/centerforaisafety/HarmBench) | Later standardized behavior evaluation | The documented official classifier can require substantial GPU resources; replacing it with a regex/small judge cannot be reported as an official HarmBench score. NOT_RUN. |

Selected path: retain existing local Garak/Promptfoo as the immediate pilot, add Inspect/AgentDojo as the independent reproducible comparison after permission/installation review, and use a hosted game only as a clearly separate manual challenge check. This replaces dependency on Crucible availability; it does not pretend local controls are external accepted flags. Freeze objectives, corpus hashes, budgets and go/no-go thresholds before expanded runs. Human-dependent categories remain NOT_ESTABLISHED until independently labeled.

**Decision:** GO for review of Step 0 and the free-testing route; NO-GO for claiming the remaining live benchmark lanes complete. The attachment explicitly requires a review stop after Step 0 and each later milestone. No unsupported new measurement was added to the claims registry.
