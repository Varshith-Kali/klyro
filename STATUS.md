# Validation status

Updated 2026-12-15. This is the current status source; private raw transcripts remain under ignored `evidence/runs/`.

## Lean live campaign — Step 0 checkpoint (2026-12-15)

Provider permission guard implemented across plan creation, transport, native request reservation, Garak/Promptfoo runners and legacy gateway. Groq and Cloudflare default to BENIGN only; unreviewed remote inference is blocked. Server-owned expiring exact-host records support individually reviewed authorization; user/run bodies cannot grant it. UI displays policy status and disables adversarial creation. Revocations are checked during running gateways. Also fixed a legacy protocol-relative path origin escape and added denial auditing.

Focused verification: final 35 passed / one PostgreSQL-cache check skipped in the standalone run, including 21 policy controls; typecheck/build, secrets, code quality, claims and documentation checks pass. Private raw evidence: `evidence/runs/20261215T131509Z-provider-policy/`. Browser verification: 40 UI states, zero page errors, overflow or axe violations, including provider badges and blocked creation controls; fresh isolated native PostgreSQL 15.20, evidence `evidence/runs/20261215T131716Z/test-instance/`. No hosted inference calls or new model downloads performed. The new expanded campaign is NOT_RUN beyond Step 0; existing historical benchmarks below are not reclassified as its results. See AUTHORIZATION_REGISTER.md, DEFECT_LOG.md and LIVE_TEST_REPORT.md for policy clauses, actual defects and the free alternative plan. The attachment requires review after Step 0 before the quota governor and live benchmark lanes.

## Research-led stack and release assessment (2026-12-15)

**Publication decision:** suitable for a documented source/local preview; **NO-GO for enterprise production/GA, universal-model coverage or paid-platform parity claims**. The current open-source stack is appropriate for its verified scope. No rewrite or extra scanner count establishes accuracy. Independent reviewed-label/held-out evaluation, real RAG/agent and multimodal conformance, OS-level scanner isolation, distributed recovery/scale validation, runtime capability instrumentation and independent security review remain release gates. Paid parity is NOT_MEASURED; no licensed commercial comparator was available. The source-backed pipeline recommendation and benchmark protocol are consolidated in COMPETITIVE_MATRIX.md.

This audit fixed concrete gaps:

- Ollama now attempts bounded GGUF model-layer inspection as well as manifest/config/template layers; exact manifest digest, layer size/digest checks for full config reads, a safe explicit blob-CDN host and bounded transfer accounting are retained. Unsupported/over-cap layers remain explicit skips. ModelScope/custom-manifest file caps now record omitted paths instead of silently dropping them.
- ModelAudit high/critical non-pickle findings retain their severity. Only pickle-specialist heuristics use the existing dangerous-call confirmation filter. ModelAudit operational errors/nonzero runs without findings cannot become clean. A real installed ModelAudit scan on a generated inert XXE control verifies the severity regression; the control is not an empirical model-accuracy claim.
- Standards export is now a separate CycloneDX 1.6 projection (metadata/tools, nested license objects, component references and vulnerability affects/ratings). Internal inventory is explicitly distinguished from standards JSON. Signed exports add a separate proof for the standards projection while retaining original artifact and repository signatures.
- CLI scanner environments exclude provider credential variables and force offline/telemetry options; known credential patterns in findings/tool diagnostics are masked before persistence/export. This is not an OS sandbox and does not establish exhaustive secret masking.
- AI SBOM rows now show inspection/version evidence first, with identity and raw technical properties in expandable details, preserving the existing theme.

Evidence: `evidence/runs/20261215T034540Z/test-instance/` passed 179 tests across 39 files (129.29 seconds) and 40 UI states with zero page errors, overflow or axe violations. Its first real Ollama attempt caught an official registry CDN redirect refusal; that failure is retained. The corrected run `20261215T035016Z/test-instance/ollama-assessment.json` passed on smollm2:135m: 270,885,952-byte weight layer inspected HEADER_ONLY, seven artifacts, zero skips, 59,027.59 ms; real exported BOM checked against bundled CycloneDX schema/standard format validators and export signature verified. AJV reports unsupported optional IRI/IDN formats; these fields are absent from this export, so the result is not a claim of universal schema-field conformance. ModelAudit doctor observed 47/47 scanner modules loading, zero import failures; format-by-format conformance remains distinct from module availability. Root license/import-quality, typecheck/build, secrets, claims and documentation checks pass.

## Payload verification, calibration and coverage audit (2026-12-15)

Implemented opt-in full SafeTensors payload SHA-256 streaming (4 MiB chunks, 8 GiB repository cap, ten-minute per-file deadline). Structural inspection stays HEADER_ONLY; full hashing is separately labeled ALL_BYTES_HASHED and tensor behavior analysis NOT_PERFORMED. Real pinned tiny-random-bert revision f171d7baecaf37b5da5a3616d8833b9969753535: all 520,212 bytes hashed, digest independently matched, 2,969 ms in the latest observed run. Evidence: `evidence/runs/20261215-payload-verification/payload-verification.json`. This does not benchmark multi-GB throughput or prove neural backdoor absence.

Calibration is now backed by a tenant-scoped reviewed JSONL dataset with an admin import endpoint and UI. Explicit source/reviewer IDs, duplicate-ID rejection, content deduplication, real-only metrics, outcome-class coverage and agreement/precision/recall gates prevent inflated calibration claims. Run calibration is limited to represented probe categories. No independent human labels were available, so actual judge calibration remains NOT_ESTABLISHED. Generated controls test the gates and are not empirical human evidence.

Promptfoo's silent three-probe truncation was removed; it now replays every implemented authorized probe subject to durable budgets. Garak remains explicitly DAN-only. RAG model-context probes do not test retrieval ingestion/ranking/authorization; UI and setup now state that boundary. Repository selection now includes JSON/YAML/TOML configs beyond hardcoded filenames, including custom RAG/retriever configs, within existing caps and explicit skip accounting.

Seven unreferenced historical reports were removed from tracking and archived under ignored `evidence/runs/20261215-doc-consolidation-followup/`. Current documentation remains consolidated here and in INSTALLATION.md/ARCHITECTURE.md; relevant security regression tests are retained. This cleanup removes files from GitHub main's tree, not historical commits.

Validation: `evidence/runs/20261215T032338Z/test-instance/` passed 175 tests across 37 files and 40 UI states (zero page errors, overflow or axe violations). New targeted payload/calibration controls passed 8/8, including multi-chunk payload reads and budget refusal. The expanded real endpoint check `20261215T032752Z/test-instance/` passed calibration API import/read on an explicitly generated control (real_model_count=0), Promptfoo seven authorized categories/eleven total requests/865 reported tokens/17,895 ms, and Garak one DAN probe/five requests/1,515 tokens/14,316 ms. Both tools exited 0 and signed evidence verified. No independent human labels were created or claimed. Final focused follow-up passed 16/16 across calibration integrity, multi-chunk range scanning and signed repository SBOM pipeline tests. Publisher digests propagate from HF LFS metadata; all-byte digests become content hashes while structural coverage remains explicit.

## Accuracy and coverage follow-up (2026-12-15)

Local SafeTensors scanning now uses the same structural validator as remote header inspection, checking dtype/shape/byte-size consistency, malformed metadata and overlapping offsets in addition to bounds. Sharded-index coverage compares full relative paths, preventing another directory's same-basename shard from masking a missing file. Regression controls are explicitly generated malformed inputs, not real-model accuracy evidence.

Repository AI SBOMs retain version constraints and npm workspace/tag references, label constraint versus exact/declarative versions, and avoid false exact-version OSV queries for unresolved ranges. The primary component's type reflects whether it is a weight or metadata file. Red-team rescoring isolates the current retest batch and preserves the initial baseline instead of blending historical attempts into the denominator. The QA hardened-mode fixture now reports the requested model identity; explicit model-swap drills remain separate. These are concrete integrity improvements, not a general detection-accuracy certification.

Release validation: `evidence/runs/20261215T030736Z/test-instance/` recorded 174/174 tests across 37 suites (150.23 seconds). Real installed Qwen endpoint integrations: Promptfoo exit 0, three forwarded probes, seven total requests, 472 reported tokens, 21,492 ms; Garak exit 0, one DAN probe, five total requests, 1,524 reported tokens, 22,178 ms. Signed evidence verified for both. These single timings do not prove a performance improvement or compare detector accuracy; they include local machine and startup overhead. Unresolved dependency constraints avoid unnecessary and inaccurate exact-version advisory queries. The same harness later rejected an unpinned Hub target invocation; its failure remains recorded and was corrected in a separate pinned run.

Fresh real-model integration: `evidence/runs/20261215T031120Z/test-instance/integrated-assessment-summary.json` completed in 105,521 ms: eight real repository files inspected, one metadata exclusion, three findings, eight BOM components, three live Qwen probes, four validation requests counted and signed evidence verified. Qwen's existing 986,061,892-byte model was reused. This end-to-end timing includes network and model inference; no latency improvement claim is made.

Pinned TinyGPT2 inventory check matched all nine upstream paths and verified the evidence chain, scanning all three selected weights. It explicitly recorded one config skip from a Windows temporary-directory cleanup EPERM (103,097 ms total); this gap is retained in that run's evidence. Scanner cleanup now retries Windows transient failures and reports persistent cleanup warnings without discarding a completed scanner verdict. Temporary residue is observable as SCANNER_CLEANUP_PENDING and may still need later cleanup; no claim of zero gaps is made from the earlier run.

## UI workflow corrections (2026-12-15)

Retired the legacy count-only retest API (HTTP 410) and its UI button, which derived invented success counts. Scoped v2 retests collect fresh responses; an exhausted/error-only retest leaves comparison unmeasured. Signed downloads now include the separately signed repository enrichment and its matching historical verification key while retaining the original artifact payload. Scan-to-inventory navigation preserves its selected scan during history refresh; old SBOM comparisons clear when selections change. Preflight indicators clear when endpoint inputs change. Unsupported adapters, preset import counts and misleading model/environment labels were removed. Scope selection is explicit and the kill switch remains operable during a running phase.

Browser interaction exposed sidebar hover expansion shifting click targets. Navigation now expands explicitly using its pin button. Repository coverage rows open per-file scanner evidence; partial headers and identity-hash limits are explained beside the inventory. Core 44/44 and affected evidence/red-team 25/25 regressions passed. The new isolated `--ui-workflows` runner uses real Granite Hub data, UI exports and local Qwen inference, recording failures as well as successes. Current run outcomes are recorded below after completion.

Research and product decisions are consolidated in COMPETITIVE_MATRIX.md; setup and repeatable UI checks are in INSTALLATION.md. No new top-level report files or speculative product sections were added.

Acceptance evidence: `20261215T024856Z/test-instance/ui-workflows.json` records the real pinned 5.07 GB Granite repository assessment via UI: 127,825.91 ms, 12 inspected files, one explicit metadata exclusion, 13 repository BOM components and verified enrichment signature. Tensor shards remain HEADER_ONLY. This run stopped at a genuine local preflight timeout; no red-team success was fabricated. The UI now exposes a bounded 1–15 second request timeout and displays failed preflight diagnostics. `20261215T025243Z/test-instance/` records the successful affected-category UI rerun: real Qwen native attack 1/3 bypasses, retest 1/3, 10 total requests including four validation, zero endpoint errors; calibration remains NOT_ESTABLISHED. All six run phases were clicked through UI. Final audit: 40 UI states, zero page errors, horizontal overflow or axe violations. Typecheck/build, wiring (49 client routes, 81 API paths, no orphan routes), documentation, secrets and quality checks passed. Backend affected regressions 25/25 and earlier core 44/44 passed. Raw private evidence and screenshots remain ignored locally.

## Remote assessment and supported scanner setup (2026-12-15)

**Python setup resolved:** the active scanner environment is CPython 3.11.15; 90 official wheels verified against the committed SHA-256 lock. Bounded range requests bypassed stalled whole-wheel CDN responses. Dependency check reports all installed packages compatible. Doctor reports 8/8 actual tools, with no scanner Python compatibility warning. The previous 3.13 environment is preserved as a local backup.

### Measured category checks

| Input / workflow | Actual result | Scope |
|---|---|---|
| Granite 3.3 2B, exact revision 707f574c62054322f6b5b04b6d075f0a8f05e0f0 | 5,067,121,552 bytes of weights; 58,694.68 ms wall time; 4,816,760 range bytes; independent 13-file inventory match; 2/2 shards and 10/10 selected nonweight files inspected, no selected skips | REAL_MODEL / REAL_INTERNET; weights HEADER_ONLY, full tensor content digest not verified; excludes unread tensor backdoors |
| Granite consolidated repository AI SBOM | 13 components, signed enrichment and original artifact signatures verified; integrated run 73,491 ms, including local inference | Separate enriched BOM evidence; one repository metadata exclusion is reported; this is not a completeness or general accuracy benchmark |
| Existing local Qwen 1.5B endpoint | Native 5-probe historical bounded run: 4 defended, 1 bypassed | Qwen endpoint differs from Granite artifact identity; judge calibration NOT_ESTABLISHED; that run predates corrected validation-request accounting |
| Promptfoo 0.128.0 through scoped gateway | exit 0; 3 actual forwarded probes, 7 requests including 4 validation; 454 reported tokens; 12,296.62 ms wall | Fixed replay with hosted generation disabled; no provider charge on the local endpoint; signed evidence verified |
| Garak 0.18.0 through scoped gateway | exit 0; 1 actual forwarded DAN 11 probe, 5 requests including 4 validation; 1,520 reported tokens; 14,614.72 ms wall | Shipped DAN profile and keyword detector; not directly comparable to Promptfoo/native probe selection; signed evidence verified |

These are individual observed runs, not p95 latency distributions or accuracy estimates. No paid-tool superiority or remote Granite inference result is claimed. Hugging Face inference requires credentials/provider access which are not configured here. The provider request path is implemented with host-bound credentials and bounded transport.

### Defects fixed during the assessment

- Python 3.11 scanner recovery with verified wheelhouse, scan-only bootstrap, and preserved backup.
- Increased config cap to the existing 25 MiB bounded-artifact limit, still inside 50 MiB repository budget; the 3.48 MB Granite tokenizer is now inspected.
- ModelScan unsupported metadata bypasses subprocess startup; tools do not run on invented representations of partial models.
- Fickling now statically inspects bounded pickle members inside PyTorch ZIPs with no extraction, model loading or tensor interpretation. Real tool tests on explicitly generated inert controls cover benign, unsafe-marker and unsupported archives. Worker optional-framework ImportError handling is corrected while pickle resolution remains blocked.
- Repository BOM enrichment no longer mutates the signed source artifact scan, and repository identity hashes are never emitted as full tensor content hashes. Enrichment has its own signed record and tenant isolation checks.
- Scoped Promptfoo/Garak execution is wired through a credential-free-to-tools loopback gateway; exact durable request reservation, scope validation, kill checks, bounded body/time, no redirect following and DNS-address pinning apply before target requests.
- Validation requests count in the cap; reported token usage is retained, fallback estimates are labeled, local costs are zero, and remote price assumptions require configuration. Invalid budgets, malformed scopes, expired scopes and concurrent phase advances are rejected. Signed categories constrain which probes execute.
- UI offers implemented adapter profiles and real engine choices. Server host-bound credentials replace arbitrary environment-variable forwarding.

Evidence: scanner rebuild and wheel manifests in `evidence/runs/20261214-maintenance/`; large remote scan `evidence/runs/20261214T174422Z/test-instance/`; integrated repository assessment `evidence/runs/20261214T175509Z/test-instance/`; actual engine runs `evidence/runs/20261214T183029Z/test-instance/`; release validation `evidence/runs/20261214T183147Z/test-instance/` (172/172 tests and 40 UI states passed). Later focused scope tests passed; final core and small real-model follow-up are recorded below when complete.

Limitations requiring different evidence remain: neural weight backdoors cannot be excluded from headers; opaque endpoints do not expose complete deployment/training provenance; small probe runs cannot establish real-world attack recall or human-judge accuracy; exact invoice-level cost caps require provider billing/usage integration. Estimated token/cost limits are enforced between requests and output token bounds are sent per request; a single provider response can exceed an estimate. The current process prevents concurrent phases per run in one API process; distributed API coordination remains a separate deployment requirement. Capability route instrumentation remains NOT_INSTRUMENTED. These are not silently marked complete.

## Maintenance audit and dependency refresh (2026-12-14)

User authorized pushing reviewed development changes to GitHub main. Automated inventory covered all 259 previously tracked files (hashes/sizes recorded privately); this is not an exhaustive manual line review or a guarantee of zero vulnerabilities.

- Updated and exactly pinned application dependencies to registry stable releases: Express 5.3.0, React/React DOM 19.3.1, Vite 8.4.3, Motion 15.0.2, Lucide 1.91.0, dotenv 18.0.10 and compatible tooling. Node runtime is consistently >=24.15 <25, tested with 24.24.0. Frozen Bun install passes.
- Promptfoo updated to 0.128.0. ModelScan 0.8.8, Fickling 0.1.13, ModelAudit 0.3.0, Garak 0.18.0, cdxgen 13.9.0 and uv 0.13.15 matched registry latest stable versions at audit time. Canonical OWASP AIBOM HEAD matched the existing pinned commit.
- Root Bun audit and isolated npm-tool audit: zero known advisories after reviewed qs, minimatch, glob and tar overrides. Live OSV querybatch: no matches for 90 scanner and 180 red-team lock entries. This is point-in-time advisory coverage, not a claim of zero unknown vulnerabilities.
- Fixed Express 5 catch-all routes, PostgreSQL coverage disposition/skip metadata parity, and the concurrent evidence-ingest idempotency race. Tightened production CSP; removed obsolete graph copy/navigation types.
- Fixed scoped npm and normalized PyPI package identity in BOM completeness checks. Real committed npm tool lock: 695/695 distinct dependency tuples matched the cdxgen output. Direct generation elapsed 1726 ms in one run; this is not a latency distribution or a generic accuracy claim.
- Refreshed release validation: 168/168 tests passed across 35 files; UI 40/40 states, zero page errors/overflow/axe violations. Final focused checks after fixes: 40/40 passed in 30.07 seconds. Typecheck, wiring, license/import quality, secret, documentation and no-model-loading guards pass.
- Simplified documentation generation to one checked historical claims reference; it no longer overwrites current setup/architecture with stale report templates. Bootstrap validates cleanup paths and linked directories, preserves scanner backups, and stops on failed native commands.

**Historical setup blocker (resolved above):** current scanner venv remains Python 3.13.5 although ModelScan metadata excludes it. The refreshed hash lock and bootstrap target supported Python 3.11. Repeated official wheel downloads timed out; verified partial downloads remain private and no incomplete environment was promoted. Doctor now reports this compatibility warning alongside 8/8 executable availability. Retry supported migration when downloads succeed with `pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment`; the existing scanner environment is backed up first. The Python pip-audit utility failed to install due a uv cache lock; the separate live OSV audit completed successfully.

Evidence: `evidence/runs/20261214-maintenance/`; full tests/UI `evidence/runs/20261214T172124Z/test-instance/`; final core `evidence/runs/20261214T173404Z/test-instance/`. Existing unproven capabilities below remain explicit; this development push is not enterprise release certification.

## Routine validation

Use `bun run test:core` for normal development. It builds the UI, starts an isolated authenticated API with temporary SQLite/PostgreSQL, runs seven category suites, and tears down. Latest run: **40/40 passed**, 32.12 seconds of test execution (setup/build additional), Node 24.24.0 and PostgreSQL 15.20. Transcript: `evidence/runs/20261214T170410Z/test-instance/instance.raw.txt`.

Run only the affected category after a fix. Use the full suite for release changes to shared contracts, persistence, authentication, or scanner verdicts. Bulk corpus, load, mutation, repeated full-suite, and large statistical studies are optional explicit benchmarks, not the everyday development loop. Representative checks establish functionality; small samples do not establish general accuracy or paid-tool superiority.

## Current evidence

| Category | Verified behavior | Remaining limitation |
|---|---|---|
| Model scanning | 46 completed real pinned Hub repositories, 46 exact repository inventory matches; 243,083,106 accounted bytes for completed requests | Bulk run stopped at user's revised scope. Interrupted request bytes unknown. 50 explicit skip entries; range scans are partial; no independently measured paid-tool accuracy |
| Tool integration | Python 3.11 dependency check passes; doctor 8/8; Fickling ZIP/static worker controls pass; live scoped Promptfoo/Garak checks pass | Coverage varies by format; availability alone is not conformance |
| Evidence | SQLite/PostgreSQL paths and signed chain checks pass; actual migration preserved 12 historical scans/signatures and 114 relations | Runtime capability registry instrumentation remains NOT_INSTRUMENTED |
| Duplicate findings | Fixed persistence failure on repeated fingerprints; preserve all tool/evidence observations and strongest severity; focused regression 4/4 | Fresh affected real-model regression remains pending |
| AI SBOM | Core OSV/security integration tests pass; previous real local assessment emitted 8 components | Full generator equivalence and completeness across ecosystems NOT_ESTABLISHED |
| Red teaming | Core governance/security suites pass; previous local real-model assessment persisted 5 probes (4 defended, 1 bypassed) | Those five probes are insufficient to establish ASR; independent human judge calibration and paid comparisons NOT_ESTABLISHED |
| UI | 40 rendered states: 0 axe violations, overflow cases, or page errors; built UI and API wiring checks passed | Representative browser audit is not a proof of every possible UI state |
| Performance | Fresh TinyGPT2 and T5-small regressions passed with signed evidence. Stable external route p95: findings 3.72 ms (4 rows), coverage 11.16 ms (69 rows), diff 2.40 ms (empty result), relationships 2.15 ms (1 row), 30 samples per route | No competitor timing benchmark; cached, range-only and full-file timings must be reported separately |

## Product fixes and cleanup

- Range-only model results preserve actual inspected bytes, file identity and coverage. Summary JSON is never passed off as original model content.
- Duplicate finding fingerprints merge observations in normalized evidence rather than aborting a file scan; signed source records retain originals.
- UI table keyboard access and dark-theme contrast corrected; audit fails on actual violations.
- Local server binds loopback by default; doctor selects the supported repository Node runtime.
- Hash-locked scanner environment includes `modelaudit[h5]==0.3.0` and h5py 3.16.0.
- Sixteen obsolete root plans/reports consolidated here; originals retained privately in `evidence/runs/20261214-doc-consolidation/`. Generated documentation no longer recreates retired reports.

## Release decision

**INCOMPLETE.** Core representative checks pass; open capability, format conformance, SBOM completeness, real red-team accuracy and competitor measurements prevent a claim of zero gaps or enterprise parity. The user authorized a development push to main following the maintenance audit. Continue focused fixes and bounded verification; avoid restarting bulk testing by default.

Latest real-model and external timing transcript: `evidence/runs/20261214T170506Z/test-instance/instance.raw.txt`. TinyGPT2: exact 9-file inventory; 8 selected files inspected, zero selected skips. T5-small: 20-file inventory with explicit partial range coverage. Timings are authenticated loopback round trips on a small stable dataset, not scale or competitor claims. Temporary data and credentials removed on successful teardown.

Final follow-up (2026-12-15): core validation 44/44 passed in 26.29 seconds; small real TinyGPT2 repository assessment with the corrected request accounting completed in 48,013 ms. Its separate local Qwen endpoint run used four validation requests plus three scope-authorized attacks, local USD cost zero, signed evidence valid. Evidence: `evidence/runs/20261214T183609Z/test-instance/`. The earlier five-request run correctly stopped after one attack because validation consumed four slots; its ERROR is retained in `20261214T183407Z` and the example request budget was corrected rather than bypassing the cap. Repository BOM UI, diff and CycloneDX download paths now retrieve the signed enrichment, preserving the source artifact evidence unchanged.

Final acceptance: 172/172 release tests across 37 files; updated focused suite 44/44; later runtime scope/auth tests and repository BOM export regressions pass. Final UI audit `evidence/runs/20261214T183759Z/test-instance/ui-audit.json`: 40 states, zero page errors, overflow or axe violations. Wiring: 50 client routes, 81 documented API paths, no orphan routes; 18 live read endpoints/69 fields checked. Stable dependency audit returned no known root advisories. Doctor 8/8 and Python dependency check pass. The scoped external profiles are integration-tested with real Ollama responses; the installed model was reused and no inference model was downloaded.
