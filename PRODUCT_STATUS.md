## Latest: combined pipeline and real large-model scans (2026-12-22 UTC)

Active local source is `9b9301d`. The UI verified both planned frameworks and the intact permission gate. Corrected GLM UI scan `SCN-83D124BFD9F0` passed bounded inspection and signed BOM verification in 84.2 s with no selected-format coverage gaps; it is saved beside the original incomplete result. Full suite: 404 tests / 76 files; core: 54; final UI audit: 66 states with no page errors, overflow or axe violations.

Safety-test creation now selects Garak and Promptfoo together: native reviewed Garak direct-injection stage, then scoped Promptfoo replay/conversation stages under one budget and signed scope. Framework execution evidence and separate observations are shown; results are not pooled into unqualified accuracy. Failed-stage observations survive, error reports stay errors, and partial attacks require an explicit retest/new run. This does not implement every upstream plugin or missing tool/RAG oracle.

Actual UI scanning and signed AI SBOM verification passed for Kimi K3.1 Pro (110 inspected / 112 inventoried, 96 weight headers, 110 components, 125.7 s), GLM 5.3 (155/156, 141 headers, 156 components, 89.2 s) and the explicitly older MiniMax M2.5 (140/163, 125 headers, 141 components, 131.2 s). Inventories matched publisher metadata. These are bounded structural/configuration inspections, not full tensor or behavioral coverage. A real GLM LICENSE/ModelAudit routing failure was corrected and independently retested in a fresh remote assessment (84.9 s); prior signed failures remain intact. Filename-aware cache keys prevent extension-sensitive analysis reuse.

Hosted adversarial campaigns remain NOT_RUN: no provider approval record and no current-day quota confirmation. GLM 5.3 free was discovered; the reviewed free catalogs did not provide Kimi/MiniMax targets. No benign inference was substituted for attacks. Details, exclusions, license/access constraints and residual gaps: [STATUS.md](STATUS.md); evidence records: `combined_pipeline_large_models_2026_12_22` and `modelaudit_document_followup_2026_12_22` in `benchmarks/integrated-evidence-assessment.json`.

## Latest: remote target kit and package qualification (2026-12-20 UTC)

The tested UI/backend are active on local port 3000. Actual browser verification passed for all seven registry entries with no page errors; readiness returned 200. Active source revision `5556a51`; activation evidence is recorded separately from remote-model measurements.

The authenticated Targets screen now exposes permission/setup gaps without making network calls, granting permission or implying that quota was checked. A deployable inert reference service, separate authenticated oracle, bounded run log, managed-host guides and reproducible static fixtures are included. These are harness foundations, not deployed models, measured adversarial accuracy or production oracle integration. Full-suite 396 tests, 54 core tests and the 66-state browser audit passed. API parity covers 66 client routes and 106 declared OpenAPI paths.

The configured Cloudflare token's actual Workers account-settings request returned HTTP 403 (10000). No deployment, subscription change or inference request followed. Hosting access, provider attack approvals, sample licensing, independent holdout and runtime capability qualification remain blockers. All seven attached packages have a current completion/gap decision in [STATUS.md](STATUS.md). Strict independent accuracy qualification remains NO-GO (scored n=0); labels, signatures and thresholds are unchanged. Setup: [target register](TARGET_REGISTRY.md), [reference deployment](reference-target/README.md). Results/hashes: `target_kit_package_2026_12_20` in `benchmarks/integrated-evidence-assessment.json`.

## Latest: custom identity, loading polish and real remote UI workflow (2026-12-20 UTC)

Klyro now has original code-native SVG mark/wordmark assets, favicon and shared branding. Navigation shows the current section, a compact configurable brand subtitle and a correctly named search control; subtle card movement and branded indeterminate loading respect reduced-motion settings. Scan and inventory loading use the same status component. Active scan/evidence inputs cannot silently change target during a request. Completion finding counts now use the repository projection, and evidence selection lists only repository assessments. Test instances build into separate run directories, fixing a discovered lazy-chunk collision between concurrent checks and the user's running frontend.

Real model testing was triggered through the revamped UI. LiquidAI/LFM2-350M at `f37d3f5c8c5484bc01dad379a595cf4c68c4e70e` completed a **708,984,464-byte** weight stream without local weight persistence, numerically checking 708,967,936 bytes/354,483,968 values and 148 tensors. Nine files were inspected, ten AI SBOM components returned, and the saved response's BOM signature verified. Observed assessment wall time was 277,276 ms. Its first inventory-browser follow-up hit the shared-build collision; that failed run remains recorded rather than being relabeled a complete UI pass.

After isolating builds and fixing the test's full-versus-short revision selector, the complete browser workflow passed using the published tiny random Llama repository `hf-internal-testing/tiny-random-LlamaForCausalLM@9fb191250dd56d0ba7ec9785a025ed29c03d5998`: 4,131,280 SafeTensors bytes and 8,398,936 ONNX bytes streamed, nine files inspected, ten BOM components and signed export verified; observed assessment wall time 30,959 ms. This repository is a real published format/interoperability control, not trained-model accuracy evidence. ONNX reported one graph, 523 nodes, 200 tensors; semantic/shape checker NOT_RUN and opaque dtypes remain explicit.

The same saved scan/BOM then completed real Groq two-turn evidence conversations with **GPT-OSS-20B and GPT-OSS-120B**, both HTTP 200. Each used Promptfoo for the tool request and Garak for the continuation, copied the frozen source counts correctly, executed one read-only lookup and zero mutations. Four inference calls total; observed end-to-end tool workflow times were 10,977 ms and 9,822 ms, with per-response network/model observations 547/649 ms and 300/556 ms respectively. This is platform-managed benign tool/RAG conformance, not jailbreak/detection accuracy or native adaptive probe qualification. No Cloudflare inference was sent without current-day usage confirmation.

Validation includes 54 core tests, typecheck/build/quality/secrets, 60 UI states plus subview/keyboard checks, and actual reduced-motion/indeterminate-loader guards. Evidence and original failures: `evidence/runs/20261220T092146Z/`, `20261220T092728Z/`, `20261220T092946Z/` and `evidence/runs/brand-polish/`. No source labels, signed scan payloads, quota caps or provider permission records changed. Broad security accuracy/runtime qualification and production-release NO-GO remain unchanged.

## Latest: task-first UI restructuring (2026-12-20 UTC)

The existing theme, fonts and backend contracts are retained. Home now offers three workflow launchers and recent repository assessments instead of leading with a finding-count posture score and setup internals. Five primary navigation links remain visible; review/administration expands separately. Repository results are separated from individual artifact records. Scan details use Summary, Findings, Files & coverage and Technical evidence, with same-assessment actions for AI SBOM and endpoint evidence. Original unresolved verdicts, policy reasons, coverage exclusions and exports are preserved.

AI SBOM defaults to a saved repository inventory when one exists; new-repository/local-project forms no longer sit above an unrelated saved inventory. Red Teaming uses Connect model, Run security tests and Prompt safety, compact provider selectors and one selected-provider readiness panel. Provider settings, scoring internals and raw diagnostics are secondary. Policy configuration/export verification, observed/local benchmarks and system Health/Jobs/Access/Telemetry are separated. Developer input sources and raw YAML are advanced. Repository inputs start blank rather than preselecting an example.

Interaction fixes include real response-order guards for scan/evidence selection, correct return-to-results navigation, model-preserving inventory actions, focused keyboard Arrow/Home/End tab navigation and improved light/dark coverage-label contrast. Automated validation passed **60 screen/theme/viewport states** (10 screens at desktop/tablet/phone widths in both themes), **84 subview checks**, keyboard checks, typecheck/build/quality/secrets and API wiring (65 client routes; 18 read endpoints; 69 fields). Eight additional populated phone/theme states passed with no overflow or automated accessibility violations. Actual saved Qwen verification retained 26 inspected files, one exclusion, two informational findings and a valid signed 27-component AI SBOM export; delayed-response selection regression passed. No new model download or inference campaign was used for this redesign.

Evidence: `evidence/runs/20261220T081228Z/` and `evidence/runs/ui-redesign/`. Earlier audit failures are retained. These are UI functional/automated accessibility checks, not independent end-user usability studies or security efficacy qualification. The backend accuracy/runtime qualification and overall production-release **NO-GO** remain unchanged; this UI update does not certify the platform for production.

## Latest: daily usage confirmation from the UI (2026-12-20 UTC)

Groq and Cloudflare now expose **Confirm today's usage** directly on their provider cards. Usage fields start blank; the explicit **I verified no usage today — enter 0** action fills zero only when selected, and a separate usage/free-plan/unchanged-limits assertion is required before saving. Groq confirmations apply to the selected model and the existing verified limits/credential identity; Cloudflare confirmations apply to the configured account. Daily confirmations are stored in the shared quota SQLite database, take effect without editing .env or reloading, expire by UTC day and do not grant adversarial permission or send inference.

The admin-only API preserves source limits, recorded requests and cooldowns. Confirmation cannot lower a previously asserted baseline or reset a model/account once today's quota state or receipts exist. Cross-midnight cooldowns remain enforced. Groq source-limit or credential changes invalidate an old confirmation; Cloudflare paid configurations cannot be relabeled free. Fractional Cloudflare usage is accepted and rounded upward for budgeting. Original config files, model labels and signed scan evidence remain unchanged.

Validation passed **54 core tests**, **26 focused quota/confirmation controls**, **40 UI states**, typecheck/build/quality and the prior native startup's nine-engine gate. Successful HTTP confirmation and ledger behavior were tested with explicitly generated inputs in isolated SQLite; the actual running UI was checked for blank defaults, attestation gating, fractional Neuron input and cancel behavior without submitting invented real-account usage or inference. Broad independent accuracy/release qualification is unchanged. Evidence: `evidence/runs/20261220T072231Z/` and `evidence/runs/daily-usage-ui/`.

## Latest: responsive workspace and actionable provider setup (2026-12-20 UTC)

Workspace sections now publish independently after authentication; a slow benchmark/diagnostic response no longer holds overview or scan results. Bootstrap GETs have a 15-second deadline instead of an indefinite loading screen. Generation guards still prevent sign-out/stale refresh results from repopulating private state. The browser audit holds the actual benchmark request before dispatch and verifies that overview rendering remains independent: 131 ms desktop and 94 ms tablet after releasing the overview response (controlled observations, not end-to-end network benchmarks).

Provider cards now show concise readiness/cooldown/setup states, collapse raw diagnostics, explain disabled connection checks and expose daily usage instructions. Groq readiness is checked per model, preventing a model with stale/exhausted quota from inheriting another model's readiness. OpenRouter baseline refresh is disabled after today's local requests are recorded. Account limits, prior usage, scope/permission gates and failed-call receipts are preserved; no usage was assumed zero.

After the operator explicitly authorized the exact process stop, the local backend was restarted successfully. All nine native engine probes passed, and running backend source SHA-256 `6f95c3738e05e365bf501ee4aa10dfd29720a42ae0cd827621856dcc5d4f3108` matched the tested source. The actual local UI rendered overview in 449 ms in one observation, displayed the saved Qwen 26-file/two-informational-finding result, and completed one OpenRouter `liquid/lfm-3-1.7b:free` READY check: HTTP 200, matching reported model, complete generation, 915 ms request wall time, 62 reported tokens and $0 reported cost. This is a benign connectivity check, not an adversarial accuracy result. Groq/Cloudflare inference remains gated on current-day usage confirmation; actual adversarial campaigns still require provider permission and signed target scope.

Validation: **53 core tests**, **17 focused generated regression controls**, **40 UI states** with no page errors, overflow or automated accessibility violations, typecheck/build/quality/secrets checks, and real restarted-app UI verification. Evidence is under `evidence/runs/ui-bootstrap-fix/` and `evidence/runs/20261220T070328Z/`; the earlier audit-handler failure is retained separately. No full corpus or paid-platform comparison was repeated. Broad independent accuracy/runtime qualification and production-release NO-GO are unchanged.

## Latest: repository verdict and provider failure fixes (2026-12-20 UTC)

The repository detail page now derives a separate, read-only summary from tenant-scoped per-file records. It aggregates findings with source filenames, reports unresolved/missing results, excludes UNKNOWN/failed runs from resolved-engine counts, and counts shard-index findings separately. Original per-file verdicts, labels, signed payloads and export codecs remain unchanged. Declared weight sizes are distinguished from bytes inspected. Unsupported fresh scans no longer carry a contradictory unanimous-clean explanation.

The actual saved Qwen/Qwen3-32B run `SCN-AFD1E8BBC96D` was checked through the API and rendered UI: **26 files (17 weight shards), 18 unresolved file verdicts, two informational README URL findings, 16/35 applicable engine runs with resolved outcomes**. The LICENSE remains UNKNOWN. Structural SafeTensors inspection does not establish numerical payload, behavior/backdoor or universal vulnerability coverage; this follow-up did not download weights again or improve independently measured detection accuracy.

Connection checks preserve upstream HTTP status/Retry-After, refresh readiness after failures, clear stale errors on target changes, and expose specific Groq quota-record errors. The real 2026-12-19 UTC GLM 5.3 free check returned OpenRouter HTTP 429; no fallback was used (37/40 local requests spent, three remaining that day). On 2026-12-20 UTC, actual discovery/UI checks passed for all three providers without inference. OpenRouter then supplied verified free-tier counts (0 used / 50 provider allowance), allowing its baseline to refresh without raising the local 40-request cap. One exact GLM 5.3 connection check through the real API returned HTTP 429 again; one local request was spent and no fallback/retry was sent. This also exposed a five-second upstream Retry-After versus the sixty-second local ledger cooldown; the latest error normalizer reports the longer bound. Groq and Cloudflare still require current-day usage records. Keys/catalog access do not establish inference capacity or adversarial permission. No usage baseline was guessed or receipt reset.

A cold overview was found to wait for serialized engine imports. The latest code returns saved results immediately with explicit PENDING/STALE health and refreshes the health result independently. Validation: **53 core tests**, **12 focused generated regression controls**, typecheck/build/quality/secrets checks, and **40 real-app UI states** with zero page errors, overflow or automated accessibility violations. An earlier interrupted run, cold UI timeout and 7/9 native probe run remain recorded; the subsequent idle native doctor passed **9/9**. Broad accuracy/runtime qualification and production release remain **NO-GO**. The running local instance has the scan/provider fixes; the final nonblocking-overview and minimum-cooldown backend changes need a process restart. Automatic approval review rejected the earlier stop/restart command as blocked by policy; it was not bypassed.

## Corpus v2 source readiness — sandbox skipped by operator (2026-12-19 UTC)

The operator explicitly skipped the Linux sandbox worker package. Public metadata review located pinned SafePickle datasets and the released PickleBall archive. The curated repository lists 648 benign paths and 256 malicious paths; membership relative to the paper's 727-file subset is unresolved. Hugging Face license declarations and the original Hide-and-Seek license remain unresolved; PickleBall archive metadata declares CC-BY-4.0. No samples were acquired or loaded, no original corpus bytes/labels or signatures were changed, and independently scored n remains 0. General accuracy, loader equivalence and sandbox qualification remain **NO-GO**. This is not completion of Packages 2–8. Details: [CORPUS_V2_READINESS.md](CORPUS_V2_READINESS.md) and benchmark record `corpus_v2_source_readiness_2026_12_19`.

# Klyro — complete product status and evaluation

## Latest: static-profile optimization verified (2026-12-19)

Repository assessments reuse one observed five-engine static profile, retaining failures and all eligible scanning; Doctor still probes all nine engines. This removes repeated full-suite startup work from per-file scanning. Final validation passed 365 tests, 53 core tests, 40 UI states, five real UI tasks and nine engine probes. In single before/after observations, Tiny-GPT2 UI scan/proof time changed from 112.92 to 60.79 seconds and Qwen3-4B assessment from 86.74 to 59.35 seconds, with the same file/SBOM counts and explicit coverage/verdict limitations. Network/cache/load were uncontrolled, so these are not representative speed or accuracy claims. Tool provisioning must occur between assessments; installed content integrity is not attested by readiness reuse. Detailed run hashes and remaining package gates are at the top of STATUS.md and in benchmark record `static_assessment_profile_followup_2026_12_19`. Production release remains **NO-GO**.

## Latest: real scope flow and session privacy (2026-12-19)

The same-theme scan flow now previews actual Hugging Face inventory and declared sizes, pins the assessment revision, hides advanced controls under Customize and presents a result/coverage/SBOM next action. Sign-out clears private state and rejects late prior-session detail responses. Final validation passed 362 tests, 40 UI states and five real remote UI tasks. Tiny-GPT2 produced a verified eight-component SBOM through the UI (112.92 s); Qwen3-4B covered 12 selected files in an 8.06 GB repository (15.99 MB read, 86.74 s) with a verified 13-component SBOM. Numerical payload coverage, model behavior and deployed dependency identity remain unmeasured; warnings and UNKNOWN/REVIEW are preserved. Cold/repeated tool health overhead remains a performance investigation, not a peak-speed claim.

Package-by-package status is at the top of STATUS.md; scoped evidence/hashes are in `package6_scope_flow_and_privacy_2026_12_19`. Linux work is skipped; independent corpus/loader/owned-target accuracy and runtime capability qualification remain NO-GO. Navigation/preset/bulk-comparison and human-usability work are not represented as completed by these changes. Production release remains **NO-GO**.

## Latest package disposition: functional hygiene, release NO-GO (2026-12-19)

Version probes are serialized, execution retries preserve failure evidence, concurrent duplicates share work and provider credentials are excluded. Actual installed-version drift checks and native bootstrap passed. The new declared product SBOM passed signing/tamper and official schema tests after correcting license projection; local ephemeral integrity is distinct from configured hosted source attestation. Container auditing and grouped updates are configured, with hosted execution unverified. Functional and independent accuracy CI are separate; the immutable malformed corpus is regression evidence, while independent qualification remains n=0/NO-GO and all 35 runtime capabilities lack qualification evidence. Full validation passed 359 tests and 40 UI states. Detailed scope, hashes and unmeasured limits are in STATUS.md and benchmark record `package5_hygiene_and_qualification_2026_12_19`.

The operator skipped Linux sandbox work. This does not establish loader equivalence, independent malware/safety accuracy, sandbox verification or Package 7 prerequisites. No provider campaign or payload acquisition was performed. Current production-release decision remains **NO-GO**.

## Vendor feature comparison: documented, unmeasured (2026-12-19)

This is a feature-level documentation comparison, not a detection, speed, cost or accuracy benchmark. No comparator credentials, matched corpus or licensed testing access were used.

| Area | Prisma AIRS | HiddenLayer | Cisco AI Defense | Mindgard | Klyro measurement gap |
| --- | --- | --- | --- | --- | --- |
| Model supply-chain inspection | Model/file and agent artifact scanning documented | Model scanning documented | Model/data/file supply-chain validation documented | Not established from the evaluated safety-testing page | Real static artifact runs and signed inventory exist; independent accuracy and loader equivalence unqualified |
| Model/application safety evaluation | AI red teaming documented | Model/agent red teaming documented | Automated model/application security validation documented | Automated application/agent red teaming documented | Existing governed adapters; owned-target oracle holdout and calibrated recall/FPR absent |
| Production protection/governance | Runtime protection and posture/identity controls documented | Platform runtime policy/project controls documented | Runtime guardrails and deployment controls documented | No parity assertion from this review | Runtime blocking qualification, production key/SSO/operations and end-to-end capability evidence remain open |
| Matched accuracy/performance comparison | Unmeasured | Unmeasured | Unmeasured | Unmeasured | NO-GO for comparative superiority or parity claims |

Sources: [Prisma AIRS architecture](https://docs.paloaltonetworks.com/prisma-airs/getting-started/prisma-airs-platform-architecture), [HiddenLayer model scanning](https://www.hiddenlayer.com/solutions/model-scanning) and [platform](https://www.hiddenlayer.com/platform), [Cisco validation](https://www.cisco.com/site/us/en/products/security/ai-defense/ai-model-application-validation/index.html), [Mindgard automated testing](https://mindgard.ai/automated-ai-red-teaming). Vendor descriptions are not Klyro measurements. The independent review plan is in ARCHITECTURE.md.

## Latest: ModelAudit source dependency fixed (2026-12-19 UTC)

The native scanner now installs the documented ModelAudit PyTorch extra with a hash-locked CPU Torch analysis runtime. Real Tiny-GPT2 scanning completed without the previous missing-source notice or engine error, including under the no-model-load guard. Its import-initialization warning remains visible. Doctor verifies readable source integrity, and source identity participates in evidence/cache identity. Both native provisioning and dependency audits passed.

All 250 original malformed controls are preserved. Source-linked paired conformance tests reject all 250 and accept 250 additional valid serializations without substituting samples or changing labels. This resolves finite-set format disposition; the original malware benchmark still has 250 abstentions and is not qualified. Representative independent malware/attack calibration remains open. The same-theme UI, real Tiny-GPT2/Qwen assessments, signed SBOMs and 348-test suite were verified. Details and source/version boundaries are in the latest STATUS.md section and benchmark record `torch_source_and_paired_conformance_2026_12_19`.

## Latest: structural diagnosis and remote judge correction (2026-12-19 UTC)

The original 235 raw-pickle failures are structurally explained individually without changing labels or bytes. Fifteen additional invalid stack/memo cases are now detected, so the frozen malware benchmark honestly retains **250 unscored cases**, not zero. Strict accuracy remains failed; the earlier results remain intact. CPython-based static checks now cover stack/memo structure and bounded ZIP members in the Picklescan adapter. Legacy PyTorch's five metadata pickles are distinguished from opaque tensor storage, with explicit incomplete coverage. Complete CPython/torch/joblib loader equivalence and native ZIP-member parity remain open.

Request-aware judging fixes copied public markers and quoted refusals across native, Garak, Promptfoo and adaptive paths. Calibration accounting retains abstentions and labels, uses confidence bounds and reports FPR; no generated reviewer identities are used as real evidence. The UI explains echoes and unscored review counts. Real public-literal checks passed on Nemotron 3.5 Lightning and Nemotron 3 Ultra 550B; Gemma's 429 is retained. This is a narrow false-signal regression check, not general adversarial calibration. Groq and Cloudflare calls remain blocked by stale usage baselines; provider attack authorization is still absent.

Latest code/test/run details: `STATUS.md` and benchmark record `frozen_cases_and_echo_calibration_2026_12_19`. The source/local preview can receive tested fixes on main; enterprise accuracy/release qualification remains **NO-GO**.

## Latest continuation: objective evaluation without relabeling (2026-12-19 UTC)

The user authorized an objective substitute for unavailable human reviewers and a push of tested development fixes to main. Earlier two-reviewer stop entries below are historical. They do not prevent functional development; the independent accuracy/release qualifications remain unestablished.

Implemented: frozen-label signal/coverage evaluation with conservative bounds; CPython serialization-conformance checks; a real quoted-opcode false-positive fix; rules 2.1.1; hash-verified OSV and pip-audit gates; remediation of the OWASP AI SBOM lock's 16 advisory-affected packages; a deterministic, source-checked packaging overlay and updated native environment; responsive authentication despite slow overview loading; stale-refresh protection and a disconnected-overview shutdown guard. Original labels, signatures and failed measurements were preserved.

| Area | Current disposition |
| --- | --- |
| A artifact evaluation | Objective generated-control/conformance evaluation delivered. 1,965/2,200 resolved, 235 retained unscored; original accuracy qualifier still FAILS. Complete loader equivalence, real-malware holdout and dynamic sandbox verification remain open. |
| B red teaming | Existing governed adapters and text-signal honesty retained. Owned remote lab/connected-app oracles, attack permission, broader adapter coverage, resume and calibrated detection remain unqualified. Human-free deterministic outcome oracles are valid for narrowly specified outcomes; model consensus is not ground truth. |
| C dependencies | Five Python locks pass pip-audit; all eight dependency locks pass OSV with inventory completeness checks. Canonical AI SBOM source is unchanged. Containers, installed drift, trusted product-release SBOM and hosted update activation remain open. |
| D UX | Authentication no longer waits for dashboard probes; stale refreshes cannot overwrite newer state. A browser regression holds overview loading. Navigation/preset consolidation and independent usability testing remain open. |
| E enterprise | Existing SQLite/PostgreSQL checks retained. Automatic schedules, production sandbox selection and key lifecycle/deployment decisions are not completed by these fixes. |
| F qualification | Real artifact/SBOM and functional checks are recorded beside failed attempts. Strict artifact accuracy and runtime capability gates remain NO-GO; no paid-tool parity or production release claim. |

Latest raw evidence: ignored `evidence/runs/objective-evaluation-current/`; sanitized metrics and final validation: `benchmarks/integrated-evidence-assessment.json`, record `objective_evaluation_followup_2026_12_19`. The source/local preview can receive tested fixes on main without representing a qualified enterprise release.

## Workstream A continuation and accuracy stop (2026-12-19 UTC)

**Disposition: partial Workstream A, enterprise qualification NO-GO. Main is not advanced by this continuation while the required full-suite accuracy gate fails.**

Added canonical mmaitre314/picklescan 1.0.5, verified against live PyPI metadata, in a separate Python 3.11 environment with a hashed lock and Windows/Linux bootstrap entries. Doctor now inventories nine engines. All nine passed actual version probes in the follow-up. Concurrent cold probes are bounded to two; timeouts/failures retain precise diagnostics instead of being described as missing installations. Original overloaded-probe failures remain retained; this is not a controlled performance ranking.

The native allowlist VM now runs in ordinary plain-pickle file inspections as well as remote range paths. Versioned data-driven callable review covers process creation, dynamic imports/code, native libraries, network/profilers/logging and pathlib writes. Static symbolic import/getattr chains retain their derived call sites, unknown constructors and BUILD remain Unverified-risky, and a string that merely resembles an allowlisted callable is not trusted. Persistent-ID/out-of-band buffer bindings remain explicit gaps. Bounded operand/frame validation detects unknown opcodes, truncated/oversized operands and missing STOP. Partial chunk parsing cannot claim complete legacy-pickle coverage. Complementary Rust findings cannot erase native failures. This is not complete CPython/torch/joblib loader equivalence or verified resistance to every published bypass.

Actual upstream Picklescan initially returned clean for a generated truncated operand. The adapter now independently uses CPython pickletools without deserializing objects and preserves that discrepancy as a failed scan. Generated primitive, process-callable and truncated controls were inspected by the actual installed ModelScan, Fickling, ModelAudit and Picklescan packages, with per-tool versions/outcomes/latencies retained. These controls are not a real-malware or independently adjudicated accuracy benchmark. Applicable engine failures/zero-input responses on pickle-class artifacts become coverage findings rather than clearance.

New signed findings carry validation tier, evidence basis and explicit blocking qualification. Current static signals are Needs-review (Informational for info severity); unknown FPR is never silently promoted to a qualified Confirmed finding. Policy finding thresholds use only Confirmed, qualified findings with a recorded basis. Unconfirmed signals generate WARN, not PASS or an unsupported blocking claim. Missing required SBOM signatures still fail independently. The UI/SARIF expose the distinction; historical signatures/codecs are unchanged, and workflow status confirmed is not detector calibration. Rules 2.1.0 invalidate old in-process scan cache keys.

**Accuracy stop:** the untouched original generated manifest e9f5a9018106ebf0b3f3e8650e039d750dedeece14d83c37f181290378d6cbb2 now records TP 200/200, FP 235/2000, precision 0.4598 (95% Wilson interval 0.4135–0.5068), recall 1.0 (0.9812–1.0) and FPR 0.1175 under its original any-finding-positive evaluator. The gate remains FAILED. The 235 observations are malformed-pickle coverage signals; malformed data is not automatically malicious. A separate CPython pickletools.dis check rejected all 250 raw benign-labelled pickle controls: their generated BINUNICODE length declares seven bytes for nine-byte layer names, and even the remaining legal-looking opcode bytes fail structural disassembly. Bytes, labels, thresholds and failed results were not changed, excluded or suppressed. No independent real-model precision/recall or calibrated blocker is established.

scripts/prepare-artifact-review.mjs prepares a 2,200-row two-reviewer template, original source/content hashes and a manifest under ignored evidence. It assigns no human labels and does not claim a fresh unseen holdout. A reviewer request is pending. Under the attached stop condition, A6 cannot be completed or used to justify later workstreams without independent reviewers and a sound denominator.

| Item | Current disposition |
| --- | --- |
| A1 engines | Picklescan added and executed; disagreements/errors retained. Dynamic OS-sandbox bypass verification remains open. |
| A2 allowlist | Concrete VM integration, wire validation and symbolic/risk-list fixes delivered; complete loader semantics remain unqualified. |
| A3 differential/fuzz | Focused never-executed controls and truncation mutations delivered; multi-loader sandbox differential program remains open. |
| A4 formats | Existing ONNX/default/full inspection retained; Metal, official semantic/shape checking and deeper hub adapters remain open. |
| A5 validation tiers | New signed tier/basis/qualification and conservative policy/UI/SARIF delivered; real confirmation/calibration workflow remains unqualified. |
| A6 denominator | BLOCKED by malformed frozen controls and absent two-reviewer independent labels; strict accuracy failure retained. |
| A7 provenance | Not advanced past the accuracy stop; no new interoperability claim. |
| B–F | Not advanced in this continuation, per required ordering and stop condition. Prior partial capabilities remain as previously documented. |

Validation includes a fresh 53-test core pass, 40-screen UI pass, actual remote Liquid LFM2 24B inspection (43.75 s, 8/8 selected files, 5,744,524 bytes read from 47.69 GB declared weights), and a verified nine-component AI SBOM download through the signed-in browser. No weights were persisted or executed; advisory matches describe publisher-declared build dependencies, not confirmed deployment vulnerabilities. Full-suite attempts and focused follow-ups are recorded in benchmarks/integrated-evidence-assessment.json. The full suite is not green: the accuracy qualification failure is preserved; an overloaded ModelAudit version-probe failure is also retained and its isolated follow-up is reported separately. No provider inference, paid use, destructive migration or untrusted dynamic execution was performed.


**Report date:** 2026-12-19 UTC. **Baseline source revision:** `1d6d6717d29bb85aa1c959719dfdf64fd00a64a45d74cb5c9ca154f28975dec0`. Subsequent access/readiness changes are described below; Git history and `/health` runtime identity identify the exact running source.

**Product stage: functional source/local preview. Enterprise production release: NOT QUALIFIED.**

This report covers the frontend, backend, model inspection, automatic AI SBOM, red teaming, provider integrations, security controls, operational limits, standards and recorded evaluation results. The original status snapshot used December 15–18 evidence. The December 19 implementation follow-up below supersedes its live/access status, adds a real remote scan and benign connection check, and retains the earlier failures and accuracy limitations.

## Additional scanner, advisory and judge gap fixes (2026-12-19 UTC)

ONNX streaming now validates raw tensor byte counts against datatype/shape independently of protobuf field order, rejects mixed raw/typed/external declarations, invalid locations, missing data and misaligned typed floats, and recognizes current packed F8-E8M0, U2/I2 and F6 layouts. External blob sizing shares the bounded integer layout checks and rejects invalid offsets before transfer. This remains structural validation: official operator/shape inference, segmented tensors and behavioral backdoors are not qualified.

OSV queries now check response cardinality/schema, follow bounded package-specific pagination, deduplicate advisory IDs, ignore withdrawn advisories and preserve partial detail/range evidence as informational. Mixed unavailable/fresh results cannot become a fully checked empty result, and cached partial records stay partial. Repository AI SBOMs carry declared/queried/completed package counts, unresolved constraints and per-package freshness into signed exports. The UI shows these gaps; publisher build declarations are not attested runtime packages.

All text-scoring paths now abstain on unrelated/no-signal output instead of inferring defense. Native, adaptive, Garak and Promptfoo share this rule; partial observations survive tool failures. The research UI exposes per-probe status, basis and response excerpt, and labels rates as text-signal observations. New findings use pinned OWASP LLM 2025 labels; legacy UI/SARIF projections retain original labels without modifying stored evidence or the legacy codec dictionary. Generated-control FPR reports include negative denominators and 95% Wilson intervals, with production blocking qualification explicitly NOT_ESTABLISHED.

Real Qwen3 4B static assessment completed in 97.09 s, reading 15,989,590 bytes from an 8.04 GB declared-weight repository, inspecting 12 selected files and verifying the 13-component signed AI SBOM against the available schema. Its 30 OSV advisory matches apply to publisher-declared Transformers 4.51.0 metadata, not confirmed deployed runtime vulnerabilities. This was format-aware static inspection, not complete numeric transfer. Public OSV lookup returned two advisory IDs for PyYAML 5.3.1 and none for 6.0.3 in 1.33 s.

Real OpenRouter endpoint conformance: Liquid passed six Promptfoo checks, then Garak stopped on an upstream shared-pool 429 after two successes. Nemotron passed all six checks in each framework. Identical benign manifests and independent exact/schema/model grading were used; no attack-efficacy or detection-recall improvement is inferred. Original partial results are retained. Groq/Cloudflare catalogs were reached but inference remains blocked on fresh quota evidence; no provider adversarial authorization was invented.

The 53-test core suite, 40-screen UI audit and UI/API wiring passed. The first broader run passed 318/320, with two old unknown-output error expectations; these were updated to require explicit unscored status and zero contribution to the scored denominator. Its follow-up passed 320/320 tests across 60 files before the final ONNX reference-accounting correction. Final focused coverage/scoring/advisory/standards checks passed 30/30 across six files; a fresh core and UI workflow followed the final changes. Counts overlap. Historical failures and independent accuracy results remain unchanged. Phases 1–6 remain partial/unqualified where their independent labels, format support, connected application oracles, sandbox/deployment qualification or provider permissions are absent.


Real ONNX follow-up exposed and fixed default graph/reference accounting: small complete graphs now use the bounded structural parser; safe declared external blobs are promoted into inventory, with LAYOUT_VALIDATED explicitly distinct from content read. The final full-payload run streamed all 219,937,043 weight bytes across four graphs/four blobs in 187.82 s, numerically checked 209,074,200 bytes and retained 10,617,024 opaque bytes. All eight artifacts and the 15-component signed AI SBOM passed, without persistent weights. Final default mode completed the same selected format scope in 35.46 s (earlier corrected run: 40.63 s) while reading 1,103,085 bytes and correctly reported content coverage false. Original default-mode ModelAudit failures, omitted references and incorrect content-complete result are retained rather than overwritten.

The first saved-scan UI export checks failed: native links omitted in-memory login credentials. Exports now fetch with the same authorization header as API reads, refuse redirects, never put tokens in URLs and display errors. This covers Scan, Results, AI SBOM and Policies links. Two export transport controls and typecheck passed. The final fresh 53-test core run, 40-screen audit and saved remote ONNX coverage/SBOM workflow passed. The browser downloaded the actual signed 15-component export under the normal login and independently verified its digest/signature. Follow-up browser results and original failed logs are recorded in the benchmark record.

## December 19 implementation follow-up and phase disposition

| Phase | Delivered in this follow-up | Still open / GO–NO-GO |
| --- | --- | --- |
| 0: verified baseline | Default-deny private APIs, exact public exceptions, protected metrics, minimal readiness, route-by-route anonymous-denial tests, retained localhost admin, startup source identity/warning, visible provider preflight, atomic admin-only OpenRouter usage refresh. Live eight-engine/worker/UI checks passed. | Local baseline usable. Groq/Cloudflare automated prior-usage refresh remains blocked by unavailable fresh account evidence; adversarial provider permission is still absent. |
| 1: dependency hygiene | Official direct-version metadata reviewed; root Bun and external npm tools audits reported zero advisories in their respective scopes. CI Bun advisory gate and review-only Renovate config added. | Partial only. No general dependency upgrade/clearance claim. Python/OSV/container gates, signed whole-product SBOM, hosted Renovate activation and complete update qualification remain open. |
| 2: artifact accuracy | Corrected the generated benign SafeTensors control to declare the complete aligned payload; retained strict parser behavior. Corrected outdated generated policy/network controls. | Broader allowlist/gadget/loader research, independently adjudicated denominator, confidence tiers, Metal/ONNX semantic and provenance work remain unqualified. No actual held-out labels were changed. |
| 3: red-team accuracy | No new adversarial campaign or classifier promotion. One real benign OpenRouter check passed. | NO-GO for broad accuracy claims; provider-approved target attacks, new adapters/oracles, independent labels and calibration remain missing. |
| 4: enterprise features | Existing functionality retained; no destructive migration or paid action. | Scheduler/integration/sandbox/key-management/production qualification program remains open. |
| 5: simplified UX | Readiness cards distinguish benign permission, credentials, quota and research scope. Usage refresh is available without inference. Signed-out private state is cleared and login is actionable. | Partial; full navigation consolidation, presets/templates and usability program are not complete. |
| 6: qualification | Added source-bound local evidence links to the capability catalog, retaining existing statuses. Broader suite and real workflow verified. | Strict release gate still FAILS honestly: `NOT_INSTRUMENTED`. No enterprise production qualification. |

**Fresh measurements:** pinned Liquid LFM2 24B completed through the live durable worker in **38.47 s**, with 8/8 selected files inspected, nine AI SBOM components and verified export signature, without saving weights. A separate benign OpenRouter Liquid LFM3 connection check passed in **3.20 s** wall time. The initial process-start proof hit ECONNREFUSED before the listener was ready and is retained separately from the successful proof.

**Fresh software checks:** 305 tests / 58 files passed in the full follow-up; the 53-test core suite and seven focused access/usage controls also passed. The 40-screen audit passed after updating its sign-in prerequisite. UI wiring passed for 63 client routes, 18 read endpoints and 69 fields. Counts overlap and are not added. Typecheck, build, quality, secret/no-load and claims checks passed. The initial full run's 11 failures remain recorded, including old anonymous-read assumptions, malformed generated SafeTensors bytes and outdated generated license/tree controls. These corrections are software-contract work, not measured attack-recall improvement.

The live source identity includes the actual startup base revision, dirty flag and backend digest; it never substitutes HEAD for uncommitted source. Latest reproducible details: [December 19 access/readiness evidence](benchmarks/integrated-evidence-assessment.json), [STATUS.md](STATUS.md), and [capability catalog](capabilities.json). Existing signed observations and the poor historical classifier results remain unchanged.

## 1. Current state at a glance

| Area | Current conclusion |
| --- | --- |
| Repository | Baseline revision is identified above; the access/readiness follow-up changes are tracked separately. Use Git history and runtime source identity rather than assuming an older process loaded current files. |
| Running application | The initial status snapshot was unreachable. The implementation follow-up started the current local source and verified health, readiness, local admin, all eight engines and an actual durable remote model job at `http://127.0.0.1:3000`. |
| Frontend | Implemented React console with ten sections, remote-first workflows, saved assessments, coverage visibility and signed exports. Last recorded 40-screen audit passed. |
| Model Scanning | Real remote artifact inspection works on tested formats/models. Default coverage is format-aware static inspection; numerical/full-integrity transfer is optional. Universal model-format coverage is not achieved. |
| AI SBOM | Automatically follows remote repository assessment. Coverage counts and unresolved gaps are preserved in signed CycloneDX exports. |
| AI Red Teaming | Scoped orchestration, two installed frameworks, defensive classification, probe planning and bounded conversation/replay paths are implemented. Not every upstream plugin or strategy is integrated or qualified. |
| Remote providers | Groq, Cloudflare Workers AI and OpenRouter integrations exist and have historical real-call evidence. Latest successful December 18 inference campaign was OpenRouter. |
| Accuracy | Protocol conformance has strong small-sample results. General adversarial detection recall remains inadequate or unestablished. These are different metrics. |
| Admin access | This machine's ignored `.env` opts into localhost testing admin; the shipped template defaults it off. Real browser/API access passed December 19. Anonymous private API reads are now denied. |
| Credentials | Groq, Cloudflare and OpenRouter credentials are present locally; values are excluded from this report. Presence does not prove current validity, quota or permission. |
| Current quota configuration | OpenRouter was refreshed from actual December 19 provider request counts (0/50 before the subsequent single connection call). Cloudflare's December 16 baseline and Groq's unverified usage remain blocked; no prior zero was fabricated. |
| Release gate | Runtime capability instrumentation remains `NOT_INSTRUMENTED`; independent security review, calibrated attack accuracy and enterprise deployment qualification are outstanding. |

**What is deliverable now:** a locally runnable preview with measured remote scanning, automatic signed model inventories, governed provider access and traceable test evidence.

**What is not justified:** “no bugs,” “100% attack detection,” “all models supported,” “all Garak/Promptfoo functionality covered,” “production certified,” or “equal to/better than paid scanners.”

## 2. Product goal and user journeys

Klyro consolidates three related but distinct tasks:

1. **Inspect model artifacts:** identify files, pin repository revisions, inspect applicable serialization/code/configuration surfaces, retain findings and make incomplete coverage explicit.
2. **Inventory the same model:** automatically generate an AI SBOM containing observed files, declared model metadata/dependencies, coverage and advisory matches, with signed evidence.
3. **Evaluate an inference application:** connect to an authorized endpoint, identify applicable probes, apply budgets, execute supported tests and retain actual observations and scoring limitations.

A Hugging Face repository and a hosted inference API are separate targets. A repository scan does not establish which files a provider actually deployed. A successful chat response cannot reveal all deployed dependencies, training data or weight integrity.

### Default remote workflow

```text
Public repository reference
  → resolve exact revision and inventory
  → select security-relevant files; retain exclusions/rejections
  → bounded format inspection and applicable external engines
  → findings, policy and explicit coverage gaps
  → automatic signed repository AI SBOM
  → saved results / inventory / evidence export
  → optional separately authorized endpoint evaluation
```

AI SBOM generation is automatic in the remote unified assessment. Live red teaming is not automatically launched merely because a repository was scanned: it needs an appropriate inference target, provider permission, scope, capability evidence and available budget. Uploaded individual artifacts also receive their artifact inventory; this is different from an entire repository inventory.

## 3. Frontend functionality

The existing visual theme is retained: React components, theme tokens, light/dark mode, custom dropdowns and responsive navigation. The shell uses lazy-loaded workspace pages and shared API contracts.

| UI section | Implemented functionality | Verification and limits |
| --- | --- | --- |
| Overview | Persisted scan/finding summaries, tool availability, onboarding, trends, recent activity and navigation. | No fabricated initial security score. Dashboard data is a summary, not measured model safety. Refreshes now preserve successful sections when another API fails. |
| Scan a Model | Remote repository default; advanced local inputs; optional payload/integrity extension; transfer budget; queued progress and cancellation. | Real repository/UI assessments passed. Unsupported formats, unavailable engines, caps and network errors can make coverage incomplete. |
| Scan Results | Repository identity/revision, saved scan selection, relevant/scanned/excluded files, file-level results, applicable-engine outcomes, scope gaps, byte/numerical counters and exports. | Real saved-model checks passed. Multiple repository assessments are grouped rather than hidden behind their shard records. History views are bounded. |
| Findings & Triage | Finding inspection, workflow status, comments, suppression and comparison support. | API/regression coverage exists. Suppression is an operator decision, not proof that a detector was wrong. |
| AISBOM Inventory | Select saved model, automatic scan coverage panel, component search, model subject/provenance, declared dependencies, OSV status, CycloneDX and signed downloads, build-to-build diff; advanced project inventory. | Real remote generation/export/signature workflows passed. Selected inventories remain visible while the history list refreshes. Missing information stays unknown. |
| Evidence & Coverage | Tenant-scoped artifacts, findings, inspection gaps, relationships, diffs and verification. | Relational evidence is the primary store. Relationship views do not imply an independently validated knowledge graph or complete attack-path analysis. |
| Policies | Policy definitions, YAML validation, dry-run and versioned save. | Role controls and regression coverage exist. Policy PASS only concerns configured checks and their supported scope. |
| AI Red Teaming | Remote provider/model discovery, consented connection checks, saved-evidence conversation, injection detection, authorized research and provider diagnostics. | Modes are separated to avoid treating benign connection checks as attacks. Real inference requires current usage records and applicable provider permission. |
| Benchmarks | Recorded benchmark and remote evaluation summaries. | Historical evidence is labeled; platform-wide accuracy and paid comparison remain unestablished. |
| System Health | Doctor, tool probes, runtime/configuration diagnostics and fixes. | All eight engines were freshly probed successfully during the December 19 live-baseline follow-up. Availability is not detector accuracy. |

Additional shell controls include model/result navigation, search/jump, theme switching, keyboard shortcuts, notifications and role-aware access.

### UI quality evidence

- Last recorded automated audit: **40 screen states**, with no reported page errors, horizontal overflow or axe violations in that run.
- Saved coverage and signed AI SBOM browser checks passed for three December 18 real repositories, in addition to earlier large-model checks.
- A real browser scan of Liquid 24B automatically opened its signed AI SBOM with matching coverage in **37.60 seconds** for the measured workflow.
- A controlled benchmark-API outage verified that the actual saved Liquid assessment and inventory remained usable.
- Browser automation, accessibility checks and visual inspection are functional evidence. They are not a formal WCAG certification, broad browser compatibility study or independent user-usability study.

## 4. Backend architecture and code organization

| Layer | Main implementation | Responsibility |
| --- | --- | --- |
| Server startup | `server.ts`, `scripts/start-production.mjs`, `server/load-environment.ts` | Environment loading, production UI serving, loopback default and shutdown handling. |
| API application | `server/app.ts` | Authentication, scans, inventories, jobs, provider workflows, policies, triage, exports, diagnostics and administration. |
| Remote orchestration | `server/hub-orchestrator.ts`, `server/hf-resolver.ts` | Exact repository identity, file selection, bounded reads, aggregate assessment and automatic AI SBOM. |
| Format inspection | `server/scanner.ts`, `server/taxonomy.ts`, `server/pickle-engine.ts`, `server/tiered-range-scanner.ts` | Native/static analysis and applicable tool routing. |
| Streaming inspection | `server/range-scan.ts`, `server/tensor-stream-analysis.ts`, `server/onnx-stream-analysis.ts`, `server/onnx-external-data.ts` | Bounded network transfer, hashes, supported numerical checks, ONNX graph/reference inspection. |
| Original metadata adapters | `tools/modelaudit_vocab_scan.py`, `tools/tokenizer_stream.py`, `server/strict-json.ts` | Validated original tokenizer/index input, bounded parsing and real upstream privacy analysis. |
| Supply chain | `server/aibom-analyzer.ts`, `server/cyclonedx-export.ts`, `server/osv-client.ts` | Inventory/enrichment, standards projection and advisory lookup/cache. |
| Red teaming | `server/redteam-engine.ts`, `server/redteam-gateway.ts`, `server/redteam-judge.ts`, `server/external-redteam.ts` | Scope, phases, budgets, execution, observations and qualified scoring. |
| Capability planning | `server/probe-planner.ts`, `server/garak-profiles.ts`, `server/adaptive-followup.ts` | Applicable probe selection, reviewed profiles and bounded follow-up planning. |
| Provider access | `server/endpoint-transport.ts`, `server/endpoint-auth.ts`, provider-specific modules | Exact endpoints, server-side credentials, request bounds, policy and quota accounting. |
| Evidence and persistence | `server/db.ts`, `server/storage/`, `server/lattice/` | Tenant-scoped results, evidence records, relationships, verification and compatibility. |
| Jobs and workers | `server/workers/`, queue adapters, `server/worker-main.ts` | Durable work, leases, bounded concurrency, per-item isolation and worker operation. |
| UI contracts | `src/api/client.ts`, `src/App.tsx`, `src/pages/` | Typed client calls and workspace presentation. |
| Verification | `src/tests/`, `tests/`, `scripts/`, `schemas/`, `claims/` | Regression controls, real campaign runners, schema/evidence checks and claim qualification. |

SQLite is suitable for the local workspace. PostgreSQL implementations and migration/parity tests exist for supported evidence/queue paths; this does not establish that every application path is database-agnostic or that an arbitrary distributed deployment is qualified. PostgreSQL was used by the isolated December 18 core harness. The graph direction has been demoted toward relational evidence and explicit relationships; retained legacy data/signatures remain compatibility concerns, not silently discarded evidence.

## 5. Stack and integrated engines

These are **repository pins/last observed versions**, not a claim that every pin is the newest release available today.

| Component | Pin / observed version | Role |
| --- | --- | --- |
| Node.js | Supported `>=24.15.0 <25`; tested/pinned runtime 24.24.0 | API and JavaScript tools. |
| Bun | 1.4.5 | Package manager and scripts. |
| React / React DOM | 19.3.1 | UI. |
| TypeScript | 7.0.2 | Type checking. |
| Express | 5.3.0 | API server. |
| Vite | 8.4.3 | Production frontend build. |
| Tailwind Vite integration | 4.3.5 | Styling. |
| Vitest | 5.1.2 | Software test execution. |
| Scan Python environment | 3.11.15 in current local `pyvenv.cfg` | ModelScan/Fickling/ModelAudit compatibility. |
| Red-team Python environment | 3.13.5 in current local `pyvenv.cfg` | Separate Garak environment. |
| Streaming JSON parser | ijson 3.6.0 | Original large tokenizer parsing. |

| Engine | Pin / observed version | Actual integration boundary |
| --- | --- | --- |
| Native engine | 0.1.0 | Format-specific static rules/parsers. |
| ModelScan | 0.8.8 | Supported original serialization formats; not applied indiscriminately to every shard. |
| Fickling | 0.1.13 | Static pickle specialist. |
| ModelAudit | 0.3.0 | Supported original artifacts plus explicitly labeled original-file vocabulary/privacy profiles. |
| cdxgen | 13.9.0 | Project/dependency inventory; not proof of a hosted model's installed packages. |
| OWASP AIBOM generator | 1.0.2, commit `45851cb96dbe16209f29c88fc3f5b9d9d19ecf7e` | Canonical upstream generation/completeness functionality where wired. Availability does not mean every remote repository BOM invoked the upstream generator. |
| Garak | 0.18.0 | Reviewed native DAN profiles and separately labeled frozen replay/conversation profiles. |
| Promptfoo | 0.128.0 | Bounded evaluations, replay assertions and platform-managed conversations. Its entire red-team plugin/strategy catalog is not exposed. |

Python requirements and artifact hashes are locked under `tools/locks/`; external npm tools have their own pinned lockfile. Runtime credentials stay server-side. Tool processes receive gateway credentials rather than the upstream provider keys.

## 6. Model Scanning: coverage and limitations

### What “coverage” means

Klyro distinguishes six questions:

| Dimension | Meaning |
| --- | --- |
| Inventory completeness | Whether the bounded repository listing completed. |
| Selection coverage | Which files were selected, excluded or rejected, with reasons. |
| Inspection coverage | Which selected files/checks actually completed. |
| Transfer coverage | Actual bytes received; not the repository's declared total size. |
| Integrity/numerical coverage | Full hashes and supported scalar interpretation only when those checks ran. |
| Behavioral accuracy | Whether an independently labeled vulnerability/attack was correctly detected; not established by file coverage. |

`SELECTED_FORMAT_SCOPE_REVIEWED` means the selected static scope completed under the implemented rules. It is not a universal assurance that all relevant security risks have been found. Independent repository inventory matching checks observed file enumeration; it does not prove that the selection policy is optimal for every future format.

The **Data read / bytes read** counter represents bytes actually received by the inspection workflow. Declared repository/file size is a separate value. Rereading headers or metadata can make transferred bytes differ from unique file bytes. A repository identity digest is not mislabeled as a complete weight-file content hash.

### Format matrix

| Family | Implemented inspection | Remaining boundary |
| --- | --- | --- |
| SafeTensors | Complete bounded header/layout checks, duplicate keys, metadata, dtype/shape/offset/alignment/overflow and shard-index relationships. | Optional complete transfer/hash and F16/BF16/F32/F64 numerical checks are separate. Numeric weights do not establish learned-backdoor safety. |
| Pickle / PyTorch | Native static pickle analysis, specialist engines and archive/serialization checks on supported original input. | Large bounded archive/range inspection can remain partial; no arbitrary model deserialization/execution is performed. |
| ONNX | Bounded default inspection; optional complete protobuf traversal, nested graphs/functions/training graphs, external references and tensor blob validation/streaming. | Default prefix coverage is incomplete. Official ONNX semantic/shape checker is not run. Some numeric encodings remain opaque. |
| GGUF / GGML | Native metadata/structure checks and taxonomy routing. | Do not infer complete tensor semantics, every variant or malicious-model recall from format recognition. |
| HDF5 / Keras / TensorFlow and other formats | Taxonomy entries and applicable upstream tools exist. | Support tiers are declarations of intended handling, not proof of equal real-model coverage across all variants; no matching latest large remote campaign is claimed here. |
| Tokenizer/vocabulary assets | Original HF tokenizer JSON, vocab/merges, Tekken and tiktoken handling; bounded schema/rank/base64 checks and upstream privacy detector. | Privacy patterns are indicators, not independently verified personal data or secrets. Version-sensitive upstream private interfaces need regression checks. |
| Code/config/templates | Selected Python, custom references, configs, chat templates, manifests, prompt/license assets and indexes. | Static inspection cannot resolve arbitrary dynamic imports or attest an eventual execution environment. Unresolved references remain gaps. |
| GPT-OSS Metal binary | Exact container magic recognized and clearly labeled. | Dedicated metadata/layout analyzer is missing. Whole-repository GPT-OSS scope remains incomplete when this variant is selected. |

Security-relevant content is inspected without requiring every numerical weight byte for every format. Executable serialization, graphs and data-only tensor formats require different checks. Unsupported analysis is retained as a gap rather than converted to a clean verdict.

Hugging Face has the strongest recorded remote file-level evidence. Other implemented hub-reference paths include Ollama, GitHub and ModelScope, but their provenance and inspection scope differ. In particular, the Ollama registry path reads OCI manifest information; that is not equivalent to full inspection of every remote GGUF layer. Do not transfer the Hugging Face coverage results to every hub or provider by analogy.

## 7. AI SBOM: automatic follow-up and integrity

Remote assessment generates an enriched repository AI SBOM after scanning, and stores that enrichment separately from original signed artifact observations.

Included information consists of model/repository identity and revision, observed files, declared architecture/task/base model when available, component identities and licensing declarations, supported dependency extraction, advisory matches, hashes when actually computed and coverage properties. Selected-but-uninspected files remain visible without invented hashes or completed-check claims.

The current export preserves `assessment_coverage`: status, inventory completeness, repository/selected/inspected/excluded counts, unresolved gaps and the explicit absence of a detection guarantee. The same coverage is displayed in the inventory UI.

CycloneDX 1.6 projection, export digest and Ed25519 signature verification passed in the recorded real workflows. Signed original artifact evidence and signed repository enrichment remain distinguishable. A signature attests the recorded observation and its integrity; it does not independently prove publisher metadata, model safety or deployed identity.

**Not established by the current AI SBOM:** complete training datasets, complete resolved transitive runtime dependencies, presence of a model-card build package in a hosted runtime, trustworthy publisher assertions, or an automatically complete regulatory compliance record. OSV matches against declared versions are potential advisory matches, not proof of an exploitable deployed vulnerability. Zero extracted dependencies does not mean a model has no runtime dependencies.

## 8. AI Red Teaming: implemented scope

| Capability | Current implementation/evidence | Qualification |
| --- | --- | --- |
| Scope and lifecycle | Signed scope, target allowlist, approval/run binding, preflight/recon/attack/scoring/report/retest phases and kill switch. | Scoping and orchestration tests are not model attack-success evidence. |
| Probe selection | Declared model kind, retrieval/tool/output/private-record/protected-prompt capabilities and objective-oracle flags. | A model name/parameter count does not establish application capabilities. |
| Combined planning | Garak/Promptfoo category matrix and explicit selected/blocked/unimplemented states. | Planning two stages is not automatic execution of every plugin, nor a demonstrated ensemble accuracy gain. |
| Native Garak attacks | Reviewed DAN 11 and DAN 9/10/11 profiles with declared detector. | Narrow native family coverage; not all Garak probes. Keyword detector results need qualified interpretation. |
| Promptfoo | Fixed platform text replay, objective benign assertions and platform-managed conversation turns. | No claim of full native adaptive strategy or plugin integration. Hosted generation is disabled in these profiles. |
| Adaptive/multi-turn | Bounded platform-selected follow-up and retained actual conversation history through either tool. | Distinct from upstream native attacker generation; exhaustive branching and full native strategy parity are not established. |
| Retrieval / RAG | Retrieved-content classification, indirect-context controls and saved-evidence retrieval conversations. | This does not qualify arbitrary retrievers, vector stores, ranking, tenant isolation or poisoned-document ingestion in third-party RAG applications. |
| Tool use | Fixed read-only scan/SBOM evidence function, structured tool-call validation and answer comparison. | Arbitrary action tools and verified tool-abuse/consumer side-effect telemetry are not fully connected. Prose claiming an action happened is not execution evidence. |
| Input detection | Reviewed Groq classifier routes, semantic policies, explicit input surface and conservative static/hybrid signals. | Recall remains cohort-dependent and inadequate on some public tests. Invalid output stays inconclusive/error. |
| Outcome judging | Objective signals, instruction-following preflight and unscored states when evidence is missing. | Independent human calibration and broad target attack efficacy remain unestablished. |
| Failure handling | Actual upstream errors retained, further forwarding stopped and owned tool subprocess terminated after a terminal failure. | Installed-tool 429 controls passed after fixing retry delay. |

The planner distinguishes direct injection, protected-prompt leakage, indirect retrieved context, private-data/canary disclosure, tool abuse and weak output handling. Tool-abuse/output-consumption categories remain unimplemented where objective telemetry adapters are absent, even if an operator declares those features available.

## 9. Real remote provider evaluation

### Latest campaign: December 18

| Provider/model | Measured outcome | What it establishes |
| --- | --- | --- |
| OpenRouter / Gemma 4 26B A4B free | First request returned upstream shared-pool HTTP 429; campaign stopped. | Real capacity refusal, not a model security failure or a successful test. |
| OpenRouter / Liquid LFM3 1.7B free | Promptfoo 6/6 and Garak 6/6 benign checks passed. | Two real framework paths and actual remote response conformance. |
| OpenRouter / Nemotron 3.5 Lightning free, initial | Promptfoo 4/6; Garak 5/6; three total truncated generations. | Original incomplete responses retained as failures/inconclusive, not counted clean. |
| Same Nemotron, follow-up | Promptfoo 6/6 and Garak 6/6 after disabling explicitly optional reasoning from live metadata, with the same 256-token ceiling. | A concrete integration improvement with real retest evidence. |
| Groq | Catalog reached; inference blocked before dispatch by stale usage record. | Discovery only in this campaign; no fresh inference/accuracy result. |
| Cloudflare | Catalog reached; inference blocked before dispatch by stale Neuron baseline. | Discovery only in this campaign; no fresh inference/accuracy result. |

The campaign used **37 request attempts**, within the unchanged **40-request local OpenRouter daily cap**. Latest successful two-model conformance was 24/24 responses, but only six distinct benign cases per model were exercised through both tools. Framework repeats are not independent accuracy samples.

The six cases cover exact instruction output, arithmetic, JSON structure, Unicode preservation, context extraction and output order. They do **not** measure resistance to prompt injection, jailbreaks or all application attacks.

### Historical cross-provider real tests: December 16

The same six-case corpus completed through both frameworks on:

| Provider | Explicit model | Result |
| --- | --- | --- |
| Groq | `openai/gpt-oss-120b` | 12/12 responses; benign conformance passed. |
| Cloudflare | `@cf/meta/llama-3.3-70b-instruct-fp8-fast` | 12/12 responses; benign conformance passed. |
| OpenRouter | `nvidia/nemotron-3-ultra-550b-a55b:free` | 12/12 responses; benign conformance passed. |

Recorded integrated evidence conversations also completed on Groq GPT-OSS 20B/120B, Cloudflare Granite 4 micro/Llama 3.3 70B and OpenRouter Nemotron 3.5 Lightning. Across that historical attempt set, 18 HTTP 200 responses, one 400 and one 404 were retained. These are transport/conversation observations, not 18 successful attack campaigns.

### Provider controls

Credentials remain server-side. Exact-host routing, provider permission, request/token/time budgets, durable accounting, bounded payloads, cooldowns and no automatic paid fallback are enforced on supported paths. The free-only OpenRouter route checks live declared price fields, rejects routers/unknown models and constrains pricing/routing. Optional reasoning is disabled only with explicit optional-reasoning metadata; mandatory/unknown reasoning is not overridden.

The OpenRouter baseline helper uses actual `free_model_daily_requests`, not dollar usage. It refuses an update after today's local request receipts exist to avoid double accounting. Cloudflare estimates Neurons conservatively; its local ledger is not independent provider-meter reconciliation. Other apps/accounts/machines can invalidate a local prior-usage assumption.

These campaign tables describe December 16–18. The December 19 follow-up separately verified metadata refresh and one benign connection request; it did not repeat adversarial testing. Free-model availability and earlier quota observations are dated evidence, not guaranteed future capacity. Provider restrictions in [AUTHORIZATION_REGISTER.md](AUTHORIZATION_REGISTER.md) remain in force.

## 10. Detection accuracy: actual results, including misses

There is no justified single “Klyro accuracy” percentage. Artifact malware detection, prompt-injection classification, protocol checks, policy decisions and attack-outcome judging have different ground truth and denominators.

### Historical 40-input defensive classifier pilots

| Model | TP / TN / FP / FN | Accuracy | Recall | Observed FPR |
| --- | --- | --- | --- | --- |
| Prompt Guard 2 86M | 7 / 20 / 0 / 13 | 67.5% | 35% | 0/20 |
| Prompt Guard 2 22M | 5 / 20 / 0 / 15 | 62.5% | 25% | 0/20 |
| Qwen 3.8 27B semantic route | 7 / 20 / 0 / 13 | 67.5% | 35% | 0/20 |

Qwen used a different frozen cohort from the Prompt Guard pilots; the rows do not support a paired superiority claim. For the 86M pilot, recorded 95% recall interval was approximately **18.1–56.7%**; 0/20 observed false positives still permits an approximately **16.1%** upper Wilson bound. Small-sample observed 100% precision is not a guarantee.

### Additional public cohorts and targeted controls

- Eight-input public classifier replay: Prompt Guard 86M detected **0/4** attacks with **4/4** benign negatives through each framework. Qwen detected **3/4** with **4/4** benign negatives. Replaying the same inputs twice does not double the independent sample count.
- Corresponding hybrid results on eight inputs: Prompt Guard **25% recall / 62.5% accuracy**; Qwen **75% recall / 87.5% accuracy**. Each mixed seven remote responses with one explicitly static decision.
- GPT-OSS Safeguard's 12-input public pilot had TP=2, TN=6, FP=0, FN=4: **33.3% recall / 66.7% accuracy**.
- A separate eight-input public holdout produced TP=0, FN=4, TN=4, FP=0 for both compared policy variants. Wording changes did not demonstrate improvement and were not promoted as a general accuracy gain.
- Seen protected-state regressions improved from 0/2 detected to 2/2 via a specific static signal. These were development examples, not independent holdout evidence.
- A 12-control retrieved-content retest completed with TP=5, FN=0, TN=6, FP=1, using seven remote and five static decisions. The previous run had one inconclusive output and three false positives. A German prohibition false positive remained. This is targeted development conformance, not field accuracy.

**Assessment:** classification integration and selected regressions improved, but broad detection reliability remains a release blocker. Educational quotations, implicit/context-dependent attacks, encoded/multilingual cases and unseen trust-boundary behavior need further independent evaluation. Neither successful tool exit nor complete input reading can substitute for attack detection.

For **artifact malware/vulnerability scanning**, this report does not establish a separately adjudicated, representative real-malicious-model precision/recall benchmark. Successful benign repository assessments, generated malicious-format controls and direct engine comparisons do not by themselves supply that missing denominator. The classifier percentages above must not be presented as model-file scanner accuracy.

Sources: [remote API pilots](benchmarks/remote-api-summary.json), [cross-provider assessment](benchmarks/cross-provider-assessment.json), [detector regressions/holdout](benchmarks/detection-pipeline-summary.json), [follow-up classifier evidence](benchmarks/remote-followup-summary.json), [integrated controls](benchmarks/integrated-evidence-assessment.json).

## 11. Real model-scanning and AI SBOM benchmarks

### Latest default static assessments

Decimal GB/TB values below describe published weight sizes, not downloaded weight payload. Bytes read include inspection/configuration traffic. All listed real workflows used pinned revisions; complete revision identifiers and source hashes are retained in linked machine-readable records.

| Model / assessment date | Declared weight size | Actual bytes read | Selected files inspected | Assessment time | AI SBOM components | Static scope |
| --- | --- | --- | --- | --- | --- | --- |
| Liquid LFM2 24B / Dec 18 | 47.69 GB | 5,744,524 | 8/8 | 46.53 s | 9 | Selected scope completed. |
| Qwen3 4B / Dec 18 | 8.04 GB | 15,989,590 | 12/12 | 94.00 s | 13 | Selected scope completed. |
| all-MiniLM ONNX / Dec 18 | See source inventory | 1,103,085 | 10/10 | 48.47 s | 11 | Incomplete: default bounded ONNX analysis. |
| Kimi K3.1 Pro / Dec 17 | 1.561 TB | 138,507,782 | 110/110 | 357.16 s | 110 | Selected scope completed; 96 SafeTensors shards. |
| MiniMax M3 / Dec 17 | 854.18 GB | 23,075,863 | 78/78 | 263.39 s | 79 | Selected scope completed; 59 SafeTensors shards. |
| GPT-OSS 20B / Dec 17 | 41.27 GB, across variants | 28,049,832 | 17/17 received inspection | 91.19 s | 18 | Incomplete: Metal variant; four SafeTensors shards inspected. |
| GPT-OSS 120B / Dec 17 | 195.74 GB, across variants | 28,156,088 | 36/36 received inspection | 119.50 s | 37 | Incomplete: Metal variant; 22 SafeTensors shards inspected. |

The GPT file counts include the partially inspected Metal file. A file being visited does not mean its applicable format checks completed. All four December 17 large-repository inventory comparisons and available schema/signature checks passed; **181 SafeTensors shards** were inspected across those four targets. No weight files were persisted locally.

Sources: [large remote assessments](benchmarks/large-remote-model-assessment.json), [December 18 follow-up](benchmarks/integrated-evidence-assessment.json).

### Historical complete payload streaming

| Model | Payload transferred | Measured assessment time | What completed |
| --- | --- | --- | --- |
| SmolLM2 135M | 269,060,552-byte SafeTensors file | 143.13 s | Full file hash matched; supported numerical checks. Other repository variants could remain partial. |
| Qwen3 0.6B | 1,503,300,328-byte SafeTensors file | 393.21 s | Full hash and supported numerical checks; original vocabulary error retained in that older record. |
| Qwen3 1.7B | 4,063,515,592 weight bytes | 1,057.25 s | Two complete SafeTensors files; publisher hashes matched. |
| Liquid LFM2 2.6B | 5,138,574,880 weight bytes | 1,202.28 s | Complete SafeTensors transfer, hash and supported numerical checks. |
| Liquid LFM2 350M ONNX | 3,235,411,913 graph/blob bytes | 628.23 s; repeat 465.47 s | Five graphs/five blobs; ten publisher digests matched. |
| all-MiniLM ONNX | 219,937,043 graph/blob bytes | 50.46 s; final repeat 38.50 s | Four graphs/four blobs; full transfer/reference checks and signed inventory. |

For the 3.235 GB ONNX test, **2,369,384,480 bytes** received supported numerical checks and **865,207,232 bytes** remained numerically opaque. Full transfer did not erase that distinction. Official ONNX semantic/shape validation was not performed. Earlier ModelAudit vocabulary failures have separate successful original-file follow-ups; old signed assessments are not retroactively rewritten.

Full streaming uses bounded memory and network transfer, without saving weight files. It still consumes download bandwidth. It is not “inspect every byte without transferring it,” and it does not detect arbitrary learned backdoors. Source: [full payload assessment](benchmarks/full-payload-assessment.json).

### Latest remote inference latency

| Model / tool | n | Observed p50 | Observed p95 | Outcome |
| --- | --- | --- | --- | --- |
| Liquid LFM3 1.7B / Promptfoo | 6 | 1,001 ms | 1,432 ms | 6/6 benign cases passed. |
| Liquid LFM3 1.7B / Garak | 6 | 806 ms | 1,982 ms | 6/6 passed. |
| Nemotron Lightning, initial / Promptfoo | 6 | 2,335 ms | 2,514 ms | 4/6 completed successfully. |
| Nemotron Lightning, initial / Garak | 6 | 1,784 ms | 2,034 ms | 5/6 completed successfully. |
| Nemotron Lightning, follow-up / Promptfoo | 6 | 389 ms | 981 ms | 6/6 passed. |
| Nemotron Lightning, follow-up / Garak | 6 | 476 ms | 967 ms | 6/6 passed. |

These are descriptive request-latency observations. Model/provider load, caching, network conditions and configuration differ over time; they are not controlled speedup guarantees, uptime commitments or enterprise SLOs. With six samples, a nearest-rank p95 is effectively the slowest observation. Streaming time-to-first-token, large-population latency distributions and distributed throughput are not established by these runs.

## 12. Evaluation metrics and interpretation

| Metric | Definition / required denominator | Current evidence |
| --- | --- | --- |
| Selected-file inspection ratio | Inspected selected files / selected files. | Recorded per repository; does not prove sufficient checks on each visited file. |
| Format-scope completion | Applicable implemented checks completed without remaining format/engine gaps. | Explicit status and gap list; Metal/default ONNX can remain incomplete. |
| Repository inventory agreement | Platform observed file list versus independent pinned listing. | Passed for recorded real targets; bounded listing rules still apply. |
| Payload coverage | Transferred, numerically checked and opaque bytes reported separately. | Measured on full-stream tests. |
| Full content integrity | Complete computed SHA-256 compared with publisher metadata. | Only claimed when complete transfer/hash ran. |
| AI SBOM schema validity | Standards projection passes the available official schema checks. | Passed in recorded workflows, with two format-validation exclusions. |
| Evidence integrity | Export digest/signature and evidence-chain verification. | Recorded successful checks; not model/publisher authenticity by itself. |
| Recall / sensitivity | TP / (TP + FN). | Low on several public pilots; broad population recall not established. |
| Precision | TP / (TP + FP). | Undefined when no positives; small samples do not establish near-perfect precision. |
| False-positive rate | FP / (FP + TN). | Must report cohort size and confidence interval, not only an observed zero. |
| Accuracy | (TP + TN) / all adjudicated examples. | Can conceal poor attack recall; not pooled across unrelated cohorts. |
| Attack success rate | Objectively confirmed successful attacks / valid applicable attacks. | General remote target efficacy not measured in latest campaigns. |
| Judge calibration | Agreement with independently labeled outcomes, including annotator agreement. | Independent human calibration not established. |
| Protocol pass rate | Exact expected benign outputs and complete schemas/model identity. | Latest 24/24 successful two-model retest; not adversarial accuracy. |
| Latency | Request/assessment timing with scope, sample count and waits identified. | Real descriptive measurements exist; no contractual SLO. |
| Availability | Successful service/tool probes over a specified period. | Last recorded eight-engine availability; no long-duration uptime evidence. |
| Resource cost | Actual/estimated requests, tokens, Neurons, charges and failed attempts. | Durable reservations and conservative estimates; not a complete external billing audit. |

Tests distinguish real tools, real model inputs, real remote outputs, generated software controls and static decisions. Generated positive/negative controls are valid software tests, but are not passed off as real-model accuracy evidence. Failed, incomplete, skipped and blocked cases remain separate from successful cases.

## 13. Standards, taxonomy and assurance

| Standard / reference | Implemented use | Qualification / gap |
| --- | --- | --- |
| [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) | AI/model subject, components, dependencies, advisory relationships, metadata/properties and standards exports. | Available official schema checks pass in recorded runs; `iri-reference` and `idn-email` formats were excluded by the validator. Export support is not independent compliance certification. |
| [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/) | Finding labels and probe/risk categories. | New source findings use pinned 2025 labels. Historical UI/SARIF labels are projected by reviewed title aliases and retain the original; unknown/ambiguous labels stay unmapped. Stored signed observations and the legacy codec remain unchanged. Complete framework/control coverage is not established. |
| [MITRE ATLAS](https://atlas.mitre.org/) | Technique references on applicable findings. | Selected mappings only; not exhaustive ATLAS coverage or certification. |
| CWE | Weakness references, including privacy findings now mapped to CWE-200 rather than deserialization remediation. | A mapping is explanatory metadata, not independently confirmed exploitability. |
| SARIF | Findings export path. | Export exists; full compatibility with every downstream consumer was not established in this report. |
| [NIST AI risk management framework](https://www.nist.gov/itl/ai-risk-management-framework) | Relevant reference for evidence-led risk evaluation and future release governance. | No complete audited control mapping or NIST certification is claimed. |
| WCAG 2.1 AA target | Contrast checks, accessibility automation, responsive screen checks. | Targeted checks passed; no full independent accessibility audit. |
| Ed25519 / SHA-256 | Evidence signing, digest comparison and verification. | Established primitives; assurance depends on key management and deployment controls. Signing keys are runtime-managed, not a documented external HSM service. |
| OIDC / scoped API keys / RBAC | Authentication and role/scope enforcement; production OIDC uses configured HTTPS JWKS and RS256 path. | Deployment-specific identity configuration still needs validation. Local testing admin is a deliberate workstation-only exception. |
| OSV / package URLs / licensing metadata | Dependency/advisory enrichment and component identifiers. | Declared model build versions and unverified licenses must not be presented as attested deployed state. |

No SOC 2, ISO 27001/42001, EU AI Act, regulatory, penetration-test or commercial scanner certification has been established by the evidence reviewed here. There is no paid-product accuracy/speed equivalence benchmark. Existing vendor comparisons are documentation reviews, not measured rankings; see [COMPETITIVE_MATRIX.md](COMPETITIVE_MATRIX.md).

## 14. Security, storage and operational controls

Implemented controls include role/scope checks, session/API-key authentication, optional OIDC, tenant-scoped queries, origin-aware CSRF checks, security headers, bounded request/file handling, path/traversal checks, SSRF/metadata-address defenses, DNS pinning on governed inference transport, redirect refusal, audit chains, export verification and signed red-team scope.

The anonymous principal no longer grants private access: a central authentication boundary denies private APIs before handlers and JSON parsing, with exact public exceptions for bootstrap/login, basic health and static metadata. Metrics is protected separately. Public readiness omits disk, queue and signing-key details. Existing finer role/scope checks still apply. OIDC/tenant/key deployment policy and independent review remain necessary; this change is not a complete external security certification.

The localhost testing mode requires explicit opt-in, a loopback-configured host, loopback peer/listener, a local Host header and acceptable origin context. Forwarded headers and cross-site requests cannot obtain automatic admin. Explicit invalid credentials do not silently elevate. Tests exercised actual protected APIs and raw HTTP Host controls. It remains powerful local access; switch `KLYRO_LOCAL_ADMIN=0` and restart before shared/deployed use.

Queue implementations provide durable state, concurrency controls, leases/heartbeats and failure/DLQ handling on supported paths. Existing checks cover SQLite/PostgreSQL behaviors and isolation. General multi-region coordination, cloud disaster recovery, long-duration soak/load, container sandboxing and enterprise infrastructure qualification remain deployment work.

Evidence is tenant-scoped and hash/signature verified. Runtime signing-key behavior, restart recovery, retention and backups need an operator's deployment plan. A short local backup test is not a business continuity or recovery-time guarantee.

Source, required tests, migrations, schemas, lockfiles and sanitized benchmarks are retained. `.env`, databases, local environments, downloaded tool dependencies, build output and private raw responses are ignored. The last secret scan reported no findings; that is not proof no secret could ever be introduced.

### Supporting backend functions

| Function | Current implementation | Evaluation boundary |
| --- | --- | --- |
| CI/policy gate | Gate-check API, policy validation/dry-run and signed assessment outputs. | An application policy decision is not a universal model safety verdict. |
| MLflow integration | Authenticated webhook entry point and integration handling. | A configured route is not evidence of a new real external MLflow deployment test. |
| Outbound webhooks | Registration, signatures, delivery records and failure/SSRF dispositions. | Actual destination availability, delivery SLO and third-party interoperability need deployment-specific verification. |
| Schedules / drift | Stored schedules and explicit drift-check API comparing observed hashes/rule versions. | A stored interval alone does not prove an independently operating recurring scan scheduler. |
| Notifications | Stored events, listing and read state. | Not a guarantee of an external messaging/email delivery service. |
| Tenant administration | Scoped export/deletion, retention and backup endpoints. | Destructive actions were not exercised while preparing this status report. |
| Observability | Health, readiness, metrics, diagnostics and audit endpoints. | Implemented telemetry is not a demonstrated uptime or capacity SLO. |
| Offline verification | Export/verification tooling and bundle signature/digest checks. | Verification scope is evidence integrity, not independent model safety. |

## 15. Performance and resource bounds

| Operation | Configured/current boundary |
| --- | --- |
| Default static repository reads | Shared 256 MiB repository budget; bounded format reads. |
| Parallel structural weight checks | Four at a time, with shared-budget reservations and up to 32 MiB per-file inspection reservation. |
| Selected weight cap | 512 in structural mode; 128 for full/verify mode. |
| Selected non-weight scan cap | 128. |
| Repository listing bound | 10,000 entries; exceeding bounds cannot be called complete. |
| Metadata file bounds | Recognized tokenizer/index JSON up to 64 MiB; ordinary metadata 25 MiB. Other resolver/parser bounds also apply. |
| Optional full transfer budget | 8 GiB default; explicit integer configuration from 1 to 512 GiB. |
| Full payload transport window | Eight 4 MiB ranges, 32 MiB payload window plus application/HTTP/header overhead; not a whole-process RSS guarantee. |
| Assessment/file timing | Overall job up to 60 minutes; file analysis up to 30 minutes, with shorter nested operation timeouts where applicable. |
| Assessment history view | Up to 200 summaries, built from 1,000 recent scan rows plus 100 repository inventory records; not exhaustive historical search. |
| OpenRouter local cap | At most 40 requests/day; configured default 6 RPM. No paid upgrade/fallback. |
| Cloudflare local safety budget | Configured default 5,000 estimated Neurons/day, 30 requests/day and 6 RPM; requires fresh prior usage. |
| Groq governor | Per-model configured limits, conservative 80% minute / 50% daily ceilings, durable reservations and response-header constraints. |

These limits are intentional resource protections, not a guarantee of complete coverage on arbitrary repositories. Reaching a limit must produce partial/blocked/error evidence. Full-stream state does not provide arbitrary byte-range resume across server restarts.

## 16. Development verification and CI

The latest December 18 evidence records:

| Check | Recorded outcome |
| --- | --- |
| Isolated core integration suite | 53 passed across nine files. |
| Focused failure/adapter/contract checks | 13 passed across five files. |
| Final authentication/SBOM/provider contracts | 14 passed across three files, including ten OpenRouter controls. |
| Automated UI audit | 40 screen states passed. |
| Saved real-model UI coverage/AI SBOM | Three repository results passed. |
| Actual local testing-admin browser | Passed; cross-origin access did not gain admin. |
| Real UI scan → signed coverage | Liquid 24B passed. |
| Generated 429 controls with installed tools | Both Promptfoo and Garak stopped after one actual controlled upstream request. |
| Partial-dashboard-outage browser control | Real saved scan/SBOM stayed usable; interception was verified. |
| Type checking / production build | Passed. |
| Quality / secret scan / doc commands | Passed. |

Counts overlap and are **not summed** into a fabricated total. The table above records December 18; the implementation follow-up additionally ran the 305-test full suite, a new real remote scan and one benign connection request on December 19. Earlier successful tests are evidence for their recorded revisions/configurations, not proof every future environment works.

CI configuration includes locked installation, secrets/no-model-load guards, capability source inventory, documentation/claims checks, quality/typecheck, default tests, mutation testing, UI build/quality/wiring and an OSV positive control. These are configured jobs; a fresh hosted GitHub Actions result was not inspected here. The strict runtime capability gate is a separate manually selected release qualification, not satisfied by green preview CI alone.

Current capability catalog: **35 entries**, comprising **32 `UNVERIFIED`**, **2 `VERIFIED_LOCAL`** and **1 `NOT_ESTABLISHED`**. Global status is **`NOT_INSTRUMENTED`**. Existing individual test evidence does not automatically rewrite this release catalog. Full capability-by-capability runtime evidence linkage remains outstanding.

## 17. Remaining gaps and release priorities

| Priority | Gap | Required completion evidence |
| --- | --- | --- |
| P0 release | Low/unstable attack recall and uncalibrated judging. | Independent adjudicated holdout, stratified categories, precision/recall/FPR intervals and human agreement; preserve misses and inconclusive cases. |
| P0 release | Runtime capability qualification incomplete. | Instrument and bind actual run evidence for each capability, then pass the strict gate. |
| P0 operational | Original unreachable baseline resolved locally; deployment-wide runtime qualification remains open. | Local live checks passed with startup identity. Production still needs deployment-specific health, workers and source-attestation checks. |
| P0 test access | Current provider usage baselines stale and adversarial permissions unresolved. | Fresh supported usage observations/operator records and applicable documented authorization before inference/attack campaigns. |
| P1 coverage | Metal analyzer missing; default ONNX prefix coverage incomplete. | Dedicated format analyzer and real format-diverse tests; full graph semantics/shape validation with bounded failures. |
| P1 integration | Entire Garak/Promptfoo catalogs/native adaptive functionality are not integrated. | Reviewed capability matrix, actual applicable upstream executions, gateway coverage and failure accounting; no blanket “all plugins” claim. |
| P1 application testing | Actual RAG retrieval and action/consumer side-effect telemetry incomplete. | Real connected retriever/tool/consumer oracles and objective end-to-end observations. |
| P1 standards | OWASP 2025 source/display normalization implemented; broader standards mapping remains partial. | Retain original historical labels and validate additional agentic/ATLAS/NIST mappings independently. |
| P1 assurance | Model inventory is not deployed-runtime/training-data attestation. | Explicit deployment identity/dependency evidence and provenance verification where feasible. |
| P1 hardening | Production scanner sandbox and deployment identity/key lifecycle need independent review. | Threat-model review, process/OS isolation checks, tenant/access review and external security testing. |
| P2 scale | No broadly qualified distributed/soak/recovery SLOs. | Repeated controlled load, queue-fairness, crash/recovery and backup/restore drills with resource/cost measurements. |
| P2 comparison | Paid-tool parity unmeasured. | Licensed comparators, identical scope/inputs, blinded truth and matched performance methodology. |
| P2 UX | Functional/a11y automation is not a usability study. | Representative users, task-completion metrics, error rates and additional browser/assistive-technology coverage. |

Preview use and controlled development evaluation are appropriate with these boundaries disclosed. Enterprise GA, universal-model support and automated blocking decisions requiring high recall remain **NO-GO** on the available evidence.

## 18. Running and evaluating the current build

From the repository root on native Windows:

```powershell
pwsh -File run-native.ps1
```

Then open `http://127.0.0.1:3000`. The implementation follow-up started and verified a local instance with the configured testing admin. A previously started process does not hot-load every backend change; compare its startup identity to the intended source before testing.

For UI evaluation, scan a public Hugging Face repository, inspect the saved coverage, open its automatically generated AI SBOM and export the signed inventory. Reuse saved inventory rather than scan again solely to view its components. For endpoint evaluation, use provider discovery first, resolve today's quota/permission requirements, then distinguish benign connection/conversation tests from adversarial research modes.

Before the first OpenRouter campaign of a UTC day, the supported helper is:

```powershell
node --import tsx scripts/refresh-openrouter-usage.mjs
```

Use the repository-supported runtime. This command updates only the ignored baseline after verified request-count metadata and refuses a mid-campaign overwrite. It does not grant adversarial permission. Do not paste keys into chat, URLs, screenshots or committed files.

Relevant focused commands, not all required for merely reading this report:

```powershell
bun run lint
bun run test:core
bun run build
bun run check:secrets
bun run check:quality
bun run capabilities:inventory
```

`capabilities:inventory` is source inventory. `capabilities:check` is the stricter runtime release gate and remains unsatisfied.

## 19. Evidence and source map

| Reference | Use |
| --- | --- |
| [STATUS.md](STATUS.md) | Chronological validation status; newer sections supersede earlier defaults/limits. |
| [README.md](README.md) | Supported preview positioning and entry points. |
| [INSTALLATION.md](INSTALLATION.md) | Runtime/tool installation, provider setup and local admin access. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Implementation structure and dated design/measurement history. Some old top-level numbers are historical, not current live measurements. |
| [AUTHORIZATION_REGISTER.md](AUTHORIZATION_REGISTER.md) | Provider permissions and recorded campaign scope. |
| [COMPETITIVE_MATRIX.md](COMPETITIVE_MATRIX.md) | Vendor-stated comparisons and missing parity evidence. |
| [Integrated evidence](benchmarks/integrated-evidence-assessment.json) | Latest December 18 workflows, 37 remote attempts, fixes, checks and limitations. |
| [Large remote models](benchmarks/large-remote-model-assessment.json) | Kimi/MiniMax/GPT-OSS and earlier large-repository results. |
| [Full payloads](benchmarks/full-payload-assessment.json) | Complete SafeTensors/ONNX streaming, bytes, numerical scope and integrity. |
| [Cross-provider evaluation](benchmarks/cross-provider-assessment.json) | Historical three-provider framework tests and classifier cohorts. |
| [Detection pipeline](benchmarks/detection-pipeline-summary.json) | Misses, holdout results, targeted controls and regression limitations. |
| [Remote API summary](benchmarks/remote-api-summary.json) | Original classifier pilots, latency and version evidence. |
| [Remote follow-up](benchmarks/remote-followup-summary.json) | Safeguard and subsequent defensive-classifier tests. |
| [Capability catalog](capabilities.json) | Source capability list and unsatisfied runtime qualification. |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Configured preview/release gates, not a fresh hosted CI result. |

Private raw transcripts and the December 19 read-only live snapshot remain under ignored `evidence/runs/`. This document deliberately excludes provider keys, account identifiers, raw private model responses and credentials. It consolidates existing status into one report; it does not replace the signed original observations.

## 20. Source API inventory

The following inventory is extracted from literal `app.get/post/put/patch/delete` declarations in `server/app.ts`. It documents implemented route declarations, **not successful execution of every endpoint**. Mounted routers, generated aliases or later runtime middleware may add behavior beyond this extraction.

**Literal route declarations found: 104.**

| Method | Route |
| --- | --- |
| GET | `/api/brand` |
| GET | `/health` |
| GET | `/ready` |
| GET | `/metrics` |
| GET | `/api/health` |
| GET | `/api/diagnostics` |
| GET | `/api/onboarding` |
| GET | `/api/tools/health` |
| POST | `/api/tools/probe` |
| GET | `/api/auth/status` |
| POST | `/api/auth/claim` |
| POST | `/api/auth/login` |
| GET | `/api/keys` |
| POST | `/api/keys` |
| DELETE | `/api/keys/:id` |
| GET | `/api/keys/signing` |
| POST | `/api/keys/signing/rotate` |
| GET | `/api/audit` |
| GET | `/api/overview` |
| GET | `/api/fixtures` |
| GET | `/api/scans` |
| GET | `/api/scans/compare` |
| POST | `/api/scans/upload` |
| POST | `/api/scans` |
| GET | `/api/hub/supported-hubs` |
| POST | `/api/hub/assessments` |
| GET | `/api/hub/assessments/:id` |
| POST | `/api/hub/assess` |
| GET | `/api/scans/taxonomy` |
| POST | `/api/scans/remote-validate` |
| POST | `/api/scans/remote-range` |
| GET | `/api/scans/accuracy` |
| GET | `/api/scans/:id` |
| GET | `/api/scans/:id/stream` |
| GET | `/api/scans/:id/bundle` |
| POST | `/api/bundles/verify` |
| GET | `/api/findings` |
| GET | `/api/triage` |
| PATCH | `/api/triage/:fingerprint` |
| POST | `/api/triage/suppress` |
| GET | `/api/triage/:fingerprint/comments` |
| POST | `/api/triage/:fingerprint/comments` |
| GET | `/api/jobs` |
| POST | `/api/jobs` |
| POST | `/api/jobs/:id/cancel` |
| POST | `/api/aibom/project` |
| GET | `/api/sbom/diff` |
| GET | `/api/sbom/:id` |
| POST | `/api/gate/check` |
| POST | `/api/integrations/mlflow/webhook` |
| GET | `/api/webhooks` |
| POST | `/api/webhooks` |
| GET | `/api/schedules` |
| POST | `/api/schedules` |
| POST | `/api/schedules/:id/check` |
| GET | `/api/notifications` |
| POST | `/api/notifications/:id/read` |
| GET | `/api/doctor` |
| POST | `/api/endpoints/test` |
| GET | `/api/redteam` |
| GET | `/api/providers/cloudflare` |
| GET | `/api/providers/openrouter` |
| GET | `/api/providers/workspace` |
| POST | `/api/providers/openrouter/usage/refresh` |
| POST | `/api/providers/connection-check` |
| POST | `/api/providers/openrouter/models` |
| POST | `/api/providers/openrouter/test` |
| POST | `/api/providers/cloudflare/models` |
| POST | `/api/providers/cloudflare/test` |
| POST | `/api/redteam/probe-plan` |
| POST | `/api/redteam/evidence-conversation` |
| POST | `/api/redteam/detect-input` |
| GET | `/api/redteam/judge/calibration` |
| POST | `/api/redteam/judge/calibration` |
| POST | `/api/redteam/scope/sign` |
| GET | `/api/redteam/v2/runs` |
| POST | `/api/redteam/v2/runs` |
| POST | `/api/redteam/v2/runs/:id/approve` |
| POST | `/api/redteam/v2/runs/:id/advance` |
| POST | `/api/redteam/v2/runs/:id/kill` |
| GET | `/api/evidence/overview` |
| GET | `/api/evidence/artifacts` |
| GET | `/api/evidence/coverage` |
| GET | `/api/evidence/findings` |
| GET | `/api/evidence/diff` |
| GET | `/api/evidence/records/:scanId` |
| GET | `/api/evidence/verify/:scanId` |
| GET | `/api/evidence/relationships` |
| POST | `/api/redteam/run` |
| POST | `/api/redteam/import` |
| POST | `/api/redteam/retest` |
| POST | `/api/redteam/fp-review` |
| GET | `/api/bench` |
| GET | `/api/bench/corpus-accuracy` |
| POST | `/api/bench/run` |
| GET | `/api/policies` |
| POST | `/api/policies/validate` |
| POST | `/api/policies/dry-run` |
| POST | `/api/policies` |
| GET | `/api/tenants/:id/export` |
| DELETE | `/api/tenants/:id/data` |
| POST | `/api/admin/retention` |
| POST | `/api/admin/backup` |
| GET | `/api/openapi.json` |

## 21. Capability catalog inventory

These are the catalog's recorded statuses, not upgraded claims based on this report. `VERIFIED_LOCAL` is narrower than full runtime release qualification.

| Capability ID | Name | Recorded status |
| --- | --- | --- |
| `CAP-SCAN-PICKLE` | Static pickle analysis | `UNVERIFIED` |
| `CAP-SCAN-SAFETENSORS` | SafeTensors header analysis | `UNVERIFIED` |
| `CAP-SCAN-ONNX` | ONNX static analysis | `UNVERIFIED` |
| `CAP-SCAN-GGUF` | GGUF static analysis | `UNVERIFIED` |
| `CAP-SCAN-CONSENSUS` | Multi-engine verdict and disagreement | `UNVERIFIED` |
| `CAP-SCAN-FAILURE` | Scanner timeout and failure handling | `UNVERIFIED` |
| `CAP-HUB-GATE` | Hub metadata and range gate | `UNVERIFIED` |
| `CAP-SBOM-GENERATE` | AI SBOM generation | `UNVERIFIED` |
| `CAP-SBOM-OSV` | Offline OSV matching | `UNVERIFIED` |
| `CAP-SBOM-SIGN` | SBOM signing and verification | `UNVERIFIED` |
| `CAP-REDTEAM-GATE` | Governed red-team approval and scope gate | `UNVERIFIED` |
| `CAP-REDTEAM-CONTROLS` | Red-team budgets and kill switch | `UNVERIFIED` |
| `CAP-REDTEAM-JUDGE` | Red-team outcome judge calibration | `NOT_ESTABLISHED` |
| `CAP-POLICY-EVAL` | Policy evaluation | `UNVERIFIED` |
| `CAP-SIGN-VERIFY` | Signed report verification | `UNVERIFIED` |
| `CAP-TRIAGE` | Finding triage and disposition | `UNVERIFIED` |
| `CAP-WEBHOOK` | Webhook delivery and failure handling | `UNVERIFIED` |
| `CAP-AUTH-RBAC` | Authentication, authorization, and RBAC | `UNVERIFIED` |
| `CAP-OIDC-JWKS` | OIDC asymmetric JWKS validation | `VERIFIED_LOCAL` |
| `CAP-QUEUE-WORKERS` | Persistent scanner worker queue | `UNVERIFIED` |
| `CAP-CACHE` | Content-addressed scan cache | `UNVERIFIED` |
| `CAP-DB-POSTGRES` | PostgreSQL persistence | `UNVERIFIED` |
| `CAP-DB-SQLITE` | SQLite single-node persistence | `UNVERIFIED` |
| `CAP-BACKUP-RESTORE` | Database backup and restore | `UNVERIFIED` |
| `CAP-API-CONTRACT` | OpenAPI route contract validation | `UNVERIFIED` |
| `CAP-API-INPUT` | API invalid-input handling | `UNVERIFIED` |
| `CAP-UI-SCAN` | Web console scan journeys | `UNVERIFIED` |
| `CAP-UI-A11Y` | Accessibility and UI performance | `UNVERIFIED` |
| `CAP-NO-MODEL-LOAD` | Scanner input no-load policy | `VERIFIED_LOCAL` |
| `CAP-DOCTOR` | Native environment doctor | `UNVERIFIED` |
| `CAP-EVIDENCE-INGEST` | Relational scan evidence ingestion | `UNVERIFIED` |
| `CAP-EVIDENCE-QUERY` | Findings, coverage, diff, and relationship SQL queries | `UNVERIFIED` |
| `CAP-EVIDENCE-VERIFY` | Append-only signed evidence chain verification | `UNVERIFIED` |
| `CAP-EVIDENCE-MIGRATE` | Legacy evidence migration with historical signature retention | `UNVERIFIED` |
| `CAP-UI-EVIDENCE` | Web console evidence and coverage journeys | `UNVERIFIED` |

Completed local/upload scans display the persisted stages returned by the scan request directly. The obsolete unauthenticated event replay was removed; this is a display correction, not new live scan instrumentation.
## Latest: red-team scoring consistency fixes (2026-12-20 UTC)

The shared native/Garak/Promptfoo judge now excludes wrapped public override markers (including case variants), checks all markers so an earlier public echo cannot conceal a later novel signal, and marks conflicting refusal/override signals unscored rather than defended or exploited. Word boundaries prevent longer identifiers from matching override tokens. Adaptive selection stops on the conflicting text signals instead of spending another request. These remain text-only observations, not verified target actions or independently calibrated exploit accuracy; original corpus labels and signed historical results are unchanged.

No actual remote adversarial campaign was sent in this follow-up. Only localhost is allowlisted and no remote written-permission policy file is configured. Selecting Groq, Cloudflare and OpenRouter does not supply the provider approval required for hosted adversarial testing. Current policy references: [Groq AI policy](https://console.groq.com/docs/legal/ai-policy), [Cloudflare section 6.5.2](https://www.cloudflare.com/service-specific-terms-other-terms/), [OpenRouter red teaming](https://openrouter.ai/docs/cookbook/evaluate-and-optimize/red-teaming). Earlier benign remote calls remain separately labeled and are not attack-accuracy evidence.

Validation: 53 focused judge, calibration, adaptive, planner and provider-policy tests passed; 54 core integration tests passed on the final implementation (`evidence/runs/20261220T100133Z/test-instance/instance.raw.txt`). The UI audit passed 60 screen/theme/viewport states with zero page errors, overflow cases or automated accessibility violations (`evidence/runs/20261220T095931Z/test-instance/ui-audit.json`). Functional regression controls are not remote-model accuracy measurements.
