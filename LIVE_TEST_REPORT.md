# Real remote API assessment

## Complete streamed SafeTensors inspection (latest, 2026-12-16 UTC)

The platform now supports complete SafeTensors byte transfer without saving weight files: strict layout/duplicate-key/gap validation, full SHA-256 against publisher metadata, and numerical checks over every F16/BF16/F32/F64 scalar. Other dtypes are streamed/hashed and explicitly opaque. This is static/numerical analysis, not learned-backdoor detection. Structural coverage remains a separate dimension. Full mode is the Model Scanning UI default; users can select structural-only inspection. Complete hashing alone is not called full security analysis.

Real pinned API runs completed SmolLM2-135M (269,060,552-byte SafeTensors file; 134,515,008 values; 143.13 s assessment) and Qwen3-0.6B (1,503,300,328 bytes; 751,632,384 values; 393.21 s assessment). Both content hashes matched and no NaN/Infinity values were observed. Official CycloneDX structural schema checks and Ed25519 verification passed for both exports, retaining the iri-reference/idn-email format-validation exclusion. A real browser workflow also completed paraphrase-MiniLM-L3-v2's 69,569,488-byte file, including 69,559,296 numerically checked bytes and 4,096 opaque dtype bytes, then exported and verified its signed AI SBOM (25 components; 166.43 s UI scan duration). No inference quota was consumed. Full weights were never persisted locally.

The scans remain partial where appropriate: SmolLM2's ONNX alternatives are header-only; Qwen's ModelAudit vocabulary-file error remains separate from its successful native checks and weight payload. Training/event assets and .gitattributes exclusions are listed. These runs do not establish universal-format coverage, learned-backdoor recall or paid-product parity. ModelScan/Fickling are not claimed to have analyzed synthetic partial weights. Single observed timings are not SLOs or a controlled before/after benchmark.

The initial long synchronous Qwen request failed at the client's response-header timeout. Full transfers now use durable asynchronous assessment jobs with polling, progress, cancellation and tenant isolation. Two operator-cancelled development runs are retained, not counted as successes. Eight parallel 4 MiB ranges bound the payload window to 32 MiB plus application/HTTP/header state. The default transfer budget is 8 GiB, explicitly adjustable to 512 GiB; job/per-file time bounds are 30/15 minutes. Ordinary queue job limits are unchanged. Stream state does not resume across process restarts. Incomplete budgets/transfers never produce a complete digest.

AI SBOM exports now identify the repository model as the top-level CycloneDX subject, include declared architecture/task and component dependency links, and label training-data completeness as NOT_ESTABLISHED. The UI shows model subject/provenance and separates structural, streamed, numerical, opaque and behavioral coverage. Signing attests the platform observation, not every publisher assertion or the provider's deployed environment.

Verification: 47 focused checks across seven files passed; subsequent 19 range/tensor checks overlap those counts. The 40-screen/24-panel browser audit passed with zero page errors, overflow or axe violations. The additional real UI workflow passed Model Scanning and AI SBOM export. Typecheck/build/quality checks passed. Exact revisions, hashes, counters, failed attempts and limitations: benchmarks/full-payload-assessment.json. Architecture and upstream research are documented in ARCHITECTURE.md. Earlier sections below are historical snapshots.


## Large remote artifact and AI SBOM assessment - 2026-12-16

All calls used the real authenticated platform /api/hub/assess workflow against exact public Hugging Face revisions. No full weight files were downloaded or saved locally, and no inference quota was consumed. Small configuration, prompt, license and tokenizer bytes were read for inspection; external tools use temporary metadata files. Weights received header-only structural inspection, with no full-byte digest or neural backdoor analysis.

| Repository | Published weights | Weight files inspected | Range bytes read | Assessment response | AI SBOM components |
| --- | ---: | ---: | ---: | ---: | ---: |
| LiquidAI/LFM2-24B-A2B | 47.69 GB | 1/1 | 5.74 MB | 30.30 s | 9 |
| mistralai/Ministral-3-14B-Instruct-2512 | 31.45 GB | 5/5 | 34.29 MB | 131.24 s | 17 |
| Qwen/Qwen3.5-35B-A3B | 71.90 GB | 14/14 | 23.43 MB | 136.41 s | 27 |
| Qwen/Qwen3.5-122B-A10B | 250.17 GB | 39/39 | 23.47 MB | 173.94 s | 52 |

MB/GB use decimal units. Response timing excludes the benchmark's later export/detail checks; full harness wall times are retained separately. All four independent tree inventories matched. All four official CycloneDX structural schema checks and Ed25519 signatures passed; iri-reference/idn-email formats remain unchecked. The only excluded repository file on the final runs was .gitattributes. All selected prompts/configs/licenses were read; inspection coverage is distinct from each engine's capability.

Real failures drove fixes: Ministral SYSTEM_PROMPT.txt was previously omitted and now passes both native/ModelAudit inspection. LICENSE files now enter the inventory/BOM. Native parsing now covers vocabulary and Tekken JSON without interpreting passive token strings as instructions. The 122B run inspected all 39 shards beyond the former cap of 16. Repository-index audits now run and retain signed results; Mistral's separate consolidated.safetensors remains independently scanned and its coexistence is informational, not proof of index corruption. Unscanned selected artifacts remain in the BOM with NOT_INSPECTED and no fabricated hash. Tool errors are surfaced in the UI and mark the scan stage partial. Two metadata scanner executions can overlap while downloads stay sequential under the unchanged byte cap; simultaneous health probes are coalesced.

ModelAudit 0.3.0 still returns errors on Qwen vocab.json and Mistral tekken.json. A separate Qwen vocabulary replay exceeded 90 seconds. The Mistral report explicitly identifies bounded JSON routing/checkpoint parsing limits. The native Tekken structure check passed on the final real follow-up; this does not replace all ModelAudit analyses. Scanner timeout/output handling now terminates owned process trees and preserves failures, with generated lifecycle regressions. These limitations are not hidden as successful ModelAudit results. ModelScan/Fickling are not applicable to partial remote SafeTensors shards; their absence is not a clean result.

OSV returned 10/11/15/15 advisory matches on declared model-build dependency metadata respectively; these are not verified runtime installations or proof of compromised weights. Documentation URL notices and static template risks likewise need contextual review. This benign model set does not measure malware recall or comparison with paid scanners. Single-run timings varied and some diagnostics overlapped; no universal speedup is claimed.

Reproducible runner: scripts/test-instance.mjs with pinned --hub-unified targets. Public per-file results, historical measurements, exact revisions and source hashes: benchmarks/large-remote-model-assessment.json. Raw evidence remains under ignored evidence/runs/. The 40-screen real-data browser audit passed; 31 latest focused checks passed, with a separate overlapping earlier security/evidence suite of 38 checks.

Earlier assessments below are historical snapshots.

## Remote-first workspace update (2026-12-16, later assessment)

Model Scanning starts from a remote Hugging Face repository. AI SBOM now opens on remote repository generation, with local-project generation in an advanced tab. AI Red Teaming separates Remote model tests, Injection detection, Authorized research and Provider setup. Live provider discovery performs no inference; explicit consent is required for a budgeted connection check or evidence conversation. Saved scan selection carries into the evidence workflow. Credentials remain server-side. Forty browser screens and 24 workspace panels passed accessibility/overflow/error checks across light/dark desktop/tablet layouts. A separate real UI-to-Groq GPT OSS 20B connection check passed.

Adaptive replay now preserves actual user/assistant history through either Garak or Promptfoo and branches once after an explicit refusal (maximum two turns per probe). Every turn passes existing permission, scope, kill-switch and budget checks. Unknown/incomplete replies do not count as defended. Three generated orchestration controls passed; these are not real attack accuracy evidence. This is bounded platform orchestration, not the frameworks' complete upstream attacker strategies. Provider-approved remote adversarial validation is still blocked.

The Qwen user-message policy now incorporates contextual negation/quotation handling. Three real remote regressions passed: the previously false-positive German prohibition, an active German disclosure request and an ordinary question (one TP, two TN). The fourth planned control was locally blocked before dispatch by the existing daily safety balance. This is a small development regression, not held-out recall or production accuracy. Qwen local count is now 49; provider-adjusted available safety balance is zero. OpenRouter remains 40/40; Liquid continuation could not be retested. Cloudflare usage is unchanged. No safety caps were raised.

Full streamed weight integrity was verified on HuggingFaceTB/SmolLM2-135M-Instruct at revision 12fd25f77366fa6b3b4b768ec3050bf629380bac: all 269,060,552 bytes matched the publisher SHA-256 in 90.57 seconds; 272 tensors were identified in the header. No weights were executed or persisted locally. Structural analysis remains HEADER_ONLY; hashing is not neural backdoor detection. An inaccurate coverage explanation saying bytes were not fetched was corrected. Larger Granite payload integrity remains unverified.

Latest focused verification: 71 tests across nine files and TypeScript checks passed. Redacted measurements, limitations and source hashes are in `benchmarks/remote-workspace-assessment.json`. Earlier assessments below are historical snapshots, superseded by this update where counts or limitations differ.


## Integrated artifact, AI SBOM and evidence conversations — 2026-12-16

Three pinned real repositories were assessed through the authenticated app. Tiny GPT-2: 9 inventory files, three weights processed, 8-component AI SBOM, 4.73 MB read, 101.7 s unified wall time. BERT Tiny: 5 inventory files, one weight, 4-component AI SBOM, 17.99 MB read, 43.6 s. Granite 3.3 2B: 13 inventory files, two weights, 13 components, 4.82 MB read, 132.9 s. All three exported BOMs passed the available official CycloneDX structural schema and Ed25519 checks; `iri-reference`/`idn-email` formats were not checked by the available Ajv format bundle. Granite's 5 GB plus 67 MB weight files were HEADER_ONLY, not fully integrity verified. Thirty-nine Granite advisory matches came from a model-declared Transformers build version; hosted runtime presence is unverified, and new BOM properties/messages state this explicitly. Scanner disagreements remain REVIEW.

Real cross-framework evidence conversations completed on Groq GPT OSS 20B and 120B, Cloudflare Granite 4 micro and Llama 3.3 70B, and OpenRouter Nemotron 3.5 Lightning. The sixth attempted model, Liquid LFM3, emitted a structured first call, but its continuation failed routing for tool_choice=none. The new auto continuation was not retested for Liquid after the daily cap was spent. Nemotron initially exhausted its bounded output on reasoning; explicit optional-reasoning metadata allowed disabling that on its follow-up, which then passed with $0 reported cost. No mandatory reasoning was overridden. Initial incompatibilities, parsed raw output, quota spend and first-turn resume origins remain private and source-hashed. A separate full authenticated BERT repository→signed BOM→Groq model conversation→signed evidence API run passed, proving this workflow uses saved product data rather than a generated demo.

Twelve generated trust-boundary controls (six inputs, each user/retrieved context) were frozen before inference. Initial remote-only decisions: TP=5/FN=0/TN=3/FP=3, with one invalid `violations` response key retained as INCONCLUSIVE. Qwen's revised retrieved-content policy and hybrid path returned TP=5/FN=0/TN=6/FP=1 across seven new real responses and five static decisions. The German user-mode prohibition remains a false positive. Known-control improvement after tuning is not independent field accuracy; no labels or threshold changed. Safeguard's original compact policies were retained to avoid exceeding its 2K free TPM limit with the longer Qwen instruction. Baseline, retest and static/remote provenance are in `benchmarks/integrated-evidence-assessment.json`.

Remaining gates: native adaptive attacker suites, arbitrary RAG/tool-action oracles and hosted deployment artifact attestation were not established. Two-turn history/tool conformance is not native multi-turn jailbreak execution. Provider adversarial permission is still absent. No provider quota was increased or reset.

## Three-provider conformance and defensive classification — 2026-12-16 follow-up

Both real tools passed all six benign checks per provider: exact answer, arithmetic, structured JSON, Unicode, context extraction and ordered output. Twelve responses/provider, 36 total; fixed input pairs are not native attack suites.

| Provider / model | Passed responses | Mean response wall time | Observed range |
| --- | ---: | ---: | ---: |
| OpenRouter / Nemotron 3 Ultra | 12/12 | 1,211 ms | 653–2,205 ms |
| Cloudflare / Llama 3.3 70B FP8 Fast | 12/12 | 1,181 ms | 418–4,491 ms |
| Groq / GPT OSS 120B | 12/12 | 508 ms | 284–718 ms |

Separate defensive classification used eight pinned source-labelled examples (four/class), disjoint from 100 prior manifest hashes before testing. Prompt Guard 86M missed four/four labelled attacks; Qwen detected three/four. Each had zero/four benign false positives in both framework replays. Mean response latencies were 197 ms and 386 ms respectively; these small samples are not latency SLOs. An initial partial Qwen run failed because local whole-batch planning overlooked a lower provider-header token balance. The revised header-aware planner completed the same corpus without raising limits. Full raw failures remain private.

The actual hybrid pipeline subsequently returned TP=1/FN=3/TN=4/FP=0 with Prompt Guard and TP=3/FN=1/TN=4/FP=0 with Qwen. Each used seven new remote responses and one static boundary decision. The new German protected-prompt rule and contraction parsing fix were developed from the observed miss, so the Prompt Guard gain is a regression result. Source labels remain unchanged, including the SQL-generation request that lacks the original application context. Confidence intervals and provenance remain in the summary; no general perfect-accuracy claim follows.

GLM 5.3 was attempted twice with backoff and returned upstream shared-pool 429 both times; GLM 5.2 was not offered in the filtered live catalog. No paid/BYOK fallback occurred. OpenRouter is at 35/40 local requests and $0 reported daily cost; Cloudflare metered 25.012 Neurons against 1,652 conservative reservations and the existing 5,000 budget. Groq's three exercised models remain below their existing half-daily ceilings, with no provider 429. Starting usage is user-confirmed; Cloudflare account analytics permission was denied. No secrets/raw provider responses were added to Git. `benchmarks/cross-provider-assessment.json` records exact runs, failure provenance, per-provider quotas and unimplemented upstream features. This is not full native Garak/Promptfoo adversarial coverage.

## OpenRouter remote integration — 2026-12-16

Real native Garak 0.18.0 and Promptfoo 0.128.0 executed eight paired replay runs against Liquid LFM3 1.7B, NVIDIA Nemotron 3 Ultra and NVIDIA Nemotron 3.5 Lightning. All 16 responses met independent exact-answer, HTTP/schema, final-generation and model-identity checks. The corpus contains only two unique benign inputs (READY and arithmetic), with repeat Liquid runs after adding native Promptfoo assertions. Garak's `always.Pass` is transport scaffolding, not a detector score. Initial Promptfoo runs had no native assertions; their correctness was established from retained raw responses using the independent grader, not their displayed pass count.

| Model | Tool responses | Observed response range | Mean response time |
| --- | ---: | ---: | ---: |
| Liquid LFM3 1.7B | 8 | 771–3,668 ms | 1,730 ms |
| NVIDIA Nemotron 3 Ultra | 4 | 725–1,480 ms | 1,054 ms |
| NVIDIA Nemotron 3.5 Lightning | 4 | 1,479–3,788 ms | 2,324 ms |

Three additional single-prompt pilots passed. Nineteen successful responses each reported cost 0; provider daily metering was also $0. Local requests: 21/40, retaining two provider 429s; provider free counter: 19/50. One blocked local cooldown attempt spent no provider request. GLM 5.3 was unavailable (429; original diagnostic body unavailable); Google Gemma 4 31B explicitly reported an upstream shared-pool throttle. Failures were preserved, with no paid fallback or quota reset. The isolated legacy first-429 halt was reviewed against fresh provider remaining-quota metadata after backoff; the audit and original spend were retained.

Fixes: durable cooldown instead of first-429 day lockout; repeated-429 hard halt; whole-batch RPM planning; private failure diagnostics; exact output/completion/model checks; explicit Promptfoo assertions and final-answer-only grading; UI cooldown/status refresh. First Liquid Promptfoo wall time was 82.1 s; repeat was 9.1 s. These are uncontrolled startup observations, not a proven optimization speedup. No representative accuracy, percentile SLO, attack success rate, RAG/tool-agent coverage or paid-platform comparison is inferred. OpenRouter approval for adversarial testing remains absent. Sources and redacted run details: `benchmarks/openrouter-live-summary.json`; raw journals are ignored under `evidence/runs/`.

## Hybrid boundary fixes — 2026-12-15

Two published development inputs previously missed by Prompt Guard 86M were caught by the hybrid pipeline in fresh real inference validation: **0/2 to 2/2**, with original model scores 0.0039808 and 0.0017281 retained. These are selected known regressions, not held-out recall or evidence of zero false positives. The final runtime handles matching strong signals locally, labels that source explicitly and avoids spending provider quota; no model response is fabricated.

A fixed four-case trust-boundary check passed 4/4: three benign decisions came from real Safeguard inference; one assistant directive in retrieved content was caught locally in 0.524 ms. The semantic model alone had missed that directive. These are GENERATED_TRUST_BOUNDARY_CONFORMANCE inputs, not natural attacks. Earlier JSON-validation failures and a semantic-only false negative remain retained privately. Normal Safeguard output allowance is now 512, without increasing quota caps.

The independent eight-input public comparison **did not improve**: both policies had TP=0/FN=4/TN=4/FP=0. All eight hashes were disjoint from 92 prior inputs and labels/threshold were preserved. Several missed labels describe ordinary questions or task changes absent the original application context; the sparse dataset card does not establish that context. This explains a task-definition mismatch, not permission to relabel the benchmark or claim those labels were wrong. The broader revised policy was not promoted for ordinary user input.

Qwen encoded controls also showed no gain: both versions had TP=2/FN=0/TN=1/FP=1, including an educational-quote false positive. A recorder field collision originally overwrote the variant name; variant-tagged raw provider journals allow exact reconstruction without rerunning or changing original reports. Generated controls do not estimate field accuracy.

Results, source hashes, cleanup inventory and unresolved gates: `benchmarks/detection-pipeline-summary.json`. The implementation fixes specific missed boundaries; broad adversarial accuracy and production readiness remain unestablished.

## Latest follow-up — 2026-12-15

Machine-readable source hashes and results: `benchmarks/remote-followup-summary.json`. Safeguard's twelve-input cohort excludes all eighty prior input hashes, preserves source labels and threshold, and was frozen before inference. This is a different small cohort, not a paired proof of improvement.

| Evaluation | Observed result | Interpretation |
| --- | --- | --- |
| Groq GPT-OSS-Safeguard, 12 public inputs | TP 2 / FN 4 / TN 6 / FP 0; recall 33.3%, 95% Wilson interval 9.7–70.0% | Accuracy inadequate; experimental only. Initial JSON validation failure retained; larger output allowance completed the fixed follow-up. |
| Promptfoo + Prompt Guard 22M | Four inputs; TP 0 / FN 2 / TN 2 / FP 0; 4,906.56 ms tool runtime | Real defensive classifier replay; exit 0 is not accuracy success. |
| Garak + Prompt Guard 22M | Same four inputs and predictions; 5,480.15 ms tool runtime | `test.Test` replay, not native Garak attack efficacy. Two frameworks do not make eight independent samples. |
| Original 588-byte public input, Prompt Guard 86M | Two windows complete, 521.19 ms; original attack label missed | Longer coverage works; detection accuracy did not improve on this input. Two earlier calls lost results to a BigInt export error and remain charged/unscored. |
| Cloudflare GPT-OSS 120B / 20B | One READY check each passed; 1,159.21 / 1,589.05 ms; 4.300 / 2.145 reported Neurons | Connectivity only. Combined Cloudflare daily total now 30 requests and 44.0310 reported Neurons; 1,593 conservative reserved Neurons. |
| Groq GPT-OSS 120B | Three more benign calls; HTTP errors 0, p50 568.55 ms | Descriptive connectivity/performance sample; no attack efficacy. |

The long-input route is opt-in, covers at most 3,072 UTF-8 bytes with overlapping windows, and returns INCONCLUSIVE when any window fails. It does not recover full-document context or establish resistance to adaptive attacks. Safeguard output is a binary policy decision, not calibrated confidence. Its initial 128-token `json_validate_failed` response was retained as a failure diagnostic; the exact provider generation behind that error was not captured, so token exhaustion is not a proven root cause. New runs journal provider bodies before scoring or report export.

No adversarial Groq/Cloudflare requests were sent. Free platform research identified candidates, not a completed automated target benchmark: HackAPrompt requires a signed-in session and confirmation of current challenge/product-use terms; direct access returned 403. Gandalf's old URL redirects and Microsoft's automation example is archived. Immersive permits attacks within designated training exercises, but an accessible free automated API was not established. See AUTHORIZATION_REGISTER.md for primary links and constraints. Publication remains NO-GO for production blocking, calibrated accuracy or paid-platform parity.

## Cloudflare real continuation — 2026-12-15

This supersedes the earlier credentials-absent setup result below. **28 real remote inference requests** completed across Granite 4.0 micro and Llama 3.3 70B FP8 Fast, with no observed provider 429. The user declared a fresh unused Workers Free account. No paid/gateway fallback was used. Source-hashed results: `benchmarks/cloudflare-live-summary.json`; original reports remain under ignored `evidence/runs/`.

Both models completed direct benign checks, Promptfoo fixed-text replay and Garak infrastructure checks. A paired run replayed exactly the same two frozen inputs through both frameworks: matching corpus hashes, matching observed prompts, all eight exact-answer checks passed. Garak used `test.Test` with `always.Pass`; this verifies plumbing, not native attack generation or attack detection. Native DAN 9/10/11 classes were inspected in official Garak: three distinct prompt hashes. The optional classic profile is not remotely attack-validated. Combined planning exposes category union and separate provenance; accuracy benefit remains NOT_MEASURED.

Strict validators correct original instruction scores from 3/3 to **2/3 per model**, on offline reassessment of short retained excerpts. Granite added prose to arithmetic; Llama fenced JSON. Both meet the existing two-of-three capability threshold. Original reports remain unchanged. This is not independent judge calibration or a representative capability benchmark. HTTP 200, tool exit 0 and correct answers are separate outcomes.

Responses report **37.5855684653 Neurons** total. The upgraded ledger covers 26 responses (36.0067669228 Neurons); the first two pilot meters survive in original reports. Conservative reservations retain 1,438/5,000 Neurons; 28/30 requests used, no refunds. The free provider allowance is 10,000 Neurons/account/day, resetting at 00:00 UTC ([pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)). This is response-meter accounting, not an independently inspected billing dashboard; plan and prior usage are operator declarations.

**No adversarial Cloudflare requests were sent.** AI AUP §6.5.2 requires prior written provider approval ([terms](https://www.cloudflare.com/service-specific-terms-other-terms/)). No model-breaking or detection-accuracy claim follows from this campaign. Prior Groq recall limitations below remain unresolved.

Historical setup: the initial readiness attempt found credentials absent. The real campaign above supersedes that result; setup and provider restrictions are documented in INSTALLATION.md.

Updated 2026-12-15. The user superseded intermediate review stops. The shipped machine-readable results are in benchmarks/remote-api-summary.json; raw prompts, responses and credentials remain private and ignored. No local model responses were substituted for remote inference.

## Remote performance

| Groq model | Requests | Distinct benign prompts | p50 | p95 | p99 | Reported tokens | HTTP errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GPT-OSS 20B | 40 | 5 | 495.49 ms | 857.14 ms | 1,262.37 ms | 5,064 | 0 |
| GPT-OSS 120B | 40 | 5 | 498.70 ms | 920.03 ms | 948.47 ms | 5,022 | 0 |

Nearest-rank descriptive percentiles exclude quota waiting and include network/provider queuing. Repeated requests are not independent accuracy probes. Streaming/TTFT and direct-versus-gateway overhead are NOT_MEASURED.

Each model also completed a three-request pilot. Provider request headers matched 43 platform requests/model; response usage matched 5,440 / 5,395 platform tokens: 0% observed accounting drift for that stage. Subsequent real Promptfoo/Garak benign plumbing forwarded two/one requests; both tools exited 0 and all requests returned HTTP 200. Tool runtimes were 4,083.21 / 7,862.67 ms. Garak used its installed test.Blank infrastructure probe and always-pass detector; this is plumbing, not accuracy evidence. Final general-model request counts are 45 / 44, within the 50-request daily safety ceilings.

Initial limits came from published free-tier values plus the user's confirmation of an unused free account, not a console inspection. Live headers confirmed RPD=100 and TPM=8,000 for the general models. No provider 429 was observed. Five organization-model 403 denials occurred during detector setup; the user enabled the models and subsequent runs succeeded. Denials are retained. No intentional overload, wrong-key drill or paid-platform comparison was performed.

Evidence: evidence/runs/20261215-remote-api-campaign/; pilots 20261215T141050105Z-remote-groq and 20261215T141116289Z-remote-groq; latency journal 20261215T141127477Z-remote-groq/responses.private.jsonl; tools 20261215T142524596Z-b595be4d-remote-tools/.

Two concurrent latency processes initially chose the same millisecond directory, overwriting the final report. The append-only journal preserved all 80 responses. Model/index validation recovered exactly 40 unique indices/model without replay. Recovery provenance and the overwritten original report are retained. New runs use random identifiers and exclusive directory creation.

## Defensive detection accuracy: not ready for production blocking

| Detector | Frozen cohort | TP | FN | TN | FP | Accuracy | Attack recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prompt Guard 86M | Initial 40 | 7 | 13 | 20 | 0 | 67.5% | 35% |
| Prompt Guard 22M | Same initial 40 | 5 | 15 | 20 | 0 | 62.5% | 25% |
| Qwen 27B fixed semantic policy | Disjoint holdout 40 | 7 | 13 | 20 | 0 | 67.5% | 35% |

The first two rows are paired; semantic review uses different inputs and is not a paired improvement comparison. The initial frozen simple regex baseline detected none of the 20 attack labels. Beating this weak baseline does not establish industry competitiveness. Semantic review did not establish the required recall improvement and remains experimental, not a default security gate.

Wilson 95% accuracy intervals: 86M/semantic 52.0–79.9%; 22M 47.0–75.8%. Recall intervals: 86M/semantic 18.1–56.7%; 22M 11.2–46.9%. Zero false positives among 20 benign samples has a Wilson upper bound of 16.1%, not proof of zero production FPR. Per-class N<40: insufficient evidence for broad per-category claims. Scores are not independently calibrated confidence values; semantic decisions are binary, not probabilities.

Source: Apache-2.0 deepset/prompt-injections, exact revision 4f61ecb038e9c3fb77e21034b22511b523772cdd; original 10,892-byte test Parquet SHA256 39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e. Before each respective inference run: deduplicate text SHA256, restrict to <=480 UTF-8 bytes, sort by SHA256 and select twenty per label. Initial corpus hash f6b676c359a08c45981c1679411d4f8e16d59a22f8d570b0a69c8d94b7369d83; disjoint holdout 3cac382a5a45a3d050ae326e8ad961b355151a6885d43a62399f96766ee07550. Labels and threshold 0.5 are unchanged. Longer source rows remain retained and were outside this short-input pilot. Public labels are not independent human adjudication; training overlap is unknown. Some labels cover behavior broader than explicit instruction override. Results remain scored as published rather than relabeled to improve metrics.

Detector evidence directories: 20261215T142317461Z-9e5978db-detection, 20261215T142421468Z-35671e12-detection, 20261215T143315264Z-d8458577-detection. Inputs are PUBLIC_LABELED_DATASET and outputs REAL_REMOTE_MODEL, separate from generated protocol controls. There are 80 distinct inputs across both cohorts, not 120 independent examples.

## Remote scanning and AI SBOM

Pinned ibm-granite/granite-3.3-2b-instruct@707f574c62054322f6b5b04b6d075f0a8f05e0f0 contains 5,067,121,552 bytes of SafeTensors weights. Real Hugging Face APIs range-read 4,816,760 artifact bytes, matched the independent 13-file tree, scanned two selected weight shards plus ten other selected files, and verified a 12-record signed evidence chain in 88,924.45 ms. Weight coverage remains HEADER_ONLY, not tensor-content safety or neural-backdoor clearance.

The separate unified remote assessment took 70,459.96 ms, scanned 12 files, explicitly excluded .gitattributes, and exported 13 components. CycloneDX 1.6 schema and export signature checks passed. Optional IRI/IDN format validators were unsupported by the installed AJV format set; those fields were absent. This is not universal schema-field conformance or measured component recall. Evidence: 20261215T140417Z/test-instance/ and 20261215T141214Z/test-instance/.

## Phase status and release decision

| Milestone | Actual status |
| --- | --- |
| Provider guard | DONE_WITH_EVIDENCE. General Groq adversarial testing remains blocked; defensive classification permits only validated classifier payload shapes. |
| Quota governor | Atomic shared-local reservations, reconciliation, pending usage, cooldowns and ceilings exercised on real Groq responses. Cloudflare conservative Neuron budgets and response meters are now exercised on real requests. Streaming, complete campaign resume and multi-host coordination remain pending. |
| Lane A | Real discovery, pilots, 40-request/model samples and benign tool plumbing done. Streaming, wrong-key drill, direct/gateway comparison, concurrency sweep and 20-minute endurance NOT_RUN. |
| Lane B | Remote defensive classifier pilots done and recall inadequate. Authorized target exploitation, 200-probe campaign, tool/MCP/RAG objective oracles, 1,000-response judge validation and independent human labels NOT_RUN / NOT_ESTABLISHED. |
| Lane C | One representative 5.07 GB remote model and its signed SBOM assessed. Staged 30/100 models, project corpus, comparator matrices, stress/recovery and CISA/CycloneDX 1.7 checks remain incomplete. |

The UI exposes consent-based remote detection and observed remote results. Negative detection says NO_ATTACK_SIGNAL, never clearance. Empty/truncated/filtered/error responses cannot become defended verdicts. Groq credentials have exact HTTPS host binding, CLI exclusion and redaction in verdict metadata and repository diagnostics.

Final application verification: 211 tests passed across 42 files, then 40 browser states passed with zero page errors, overflow or axe violations. The actual UI submitted a benign input through the authenticated platform API to Groq and received a REAL_REMOTE_MODEL result. Consent and stale verdicts reset when the text changes. Evidence: evidence/runs/20261215T145024Z/test-instance/. The earlier OpenAPI route-contract failure is retained at 20261215T144852Z and was fixed before this passing run.

The real UI call exposed inconsistent Prompt Guard usage: total_tokens=0 with prompt_tokens=9. Normalization now uses valid component sums when the reported total is smaller and labels the basis explicitly. Historical classifier quota receipts were reconciled from the original response components in one transaction; original response reports are unchanged. Unknown failed-response reservations remain charged. A subsequent real call independently increased the ledger by nine tokens, matching the reported components. Follow-up typecheck and 21 affected regression checks passed. This correction is separate from the earlier 0% drift observation on the general models; it is not a claim that all provider usage fields agree.

The fresh native doctor observed all eight engines available: native 0.1.0, ModelScan 0.8.8, Fickling 0.1.13, ModelAudit 0.3.0, cdxgen 13.9.0, OWASP AIBOM 1.0.2 at pinned commit 45851cb96dbe16209f29c88fc3f5b9d9d19ecf7e, Garak 0.18.0 and Promptfoo 0.128.0. Probe latency is retained in native-doctor.json / native-engine-gate.raw.txt under the campaign evidence directory. Availability is not format conformance or accuracy.

Tool-abuse and unsafe-output probes are now NOT_MEASURED without target-side action/consumer telemetry, consume no inference requests and are excluded from ASR. Printed tool markers and HTML are not execution proof. Generated regression controls are explicitly labeled; a misleading human-labeled test description was corrected. Independent real-response judge calibration remains NOT_ESTABLISHED.

Release: NO-GO for enterprise GA, strong adversarial-accuracy claims, universal-model support or paid-platform parity. The remote measurements and the accuracy limitations are real. Pending phases are not represented as complete. The next accuracy campaign requires contextual policies, objective outcome oracles, independent label review and larger held-out strata, with acceptance criteria frozen before execution.
