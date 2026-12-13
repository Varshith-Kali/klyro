# Independent validation report

**Status:** PARTIAL; the validated work below is reproducible on this Windows workspace. This is not a release go decision for the complete competitive test plan.

## Scope and labels

This pass assessed scan-history UI clarity, a real public Hugging Face model repository, the local model-scanning and AISBOM paths already run by the local service, two independent BOM tools, a local Ollama inference endpoint, and the repository test/build/wiring checks. Measurements use `REAL_MODEL`, `REAL_TOOL`, and `REAL_INTERNET` only where the evidence says so. Evidence transcripts and raw outputs are in the git-ignored `evidence/runs/20261213T172010Z/core-validation/` directory. No malicious public sample was fetched and no untrusted model artifact was loaded or executed.

## Findings and fixes

1. **Aggregate verdict under-reported risk (high).** Scanner records use lowercase outcomes, while aggregation ranked uppercase keys. A repository with `review` files could therefore return `CLEAN`. Ranking is now case-insensitive and regression-tested against `review`, `suspicious`, `unknown`, and policy outcomes. The real run before the fix showed 4 findings and file verdicts `review`/`unknown` while its aggregate said `CLEAN`; the corrected result has not been observed through the already-running server process.
2. **Tokenizer assets were omitted from selected analysis (high).** A recursive Hub tree at the pinned revision contained 9 files. `merges.txt` and `vocab.json` were classified as generic auxiliary files. Both, plus `vocab.txt`, are now selected for scanning. The post-fix selector accounts for all 9 observed files: 8 selected, `.gitattributes` explicitly excluded, 0 rejected. Focused regression tests pass.
3. **Hub tree pagination and capped inventory were not explicit (high).** Repository resolution fetched only one tree page. It now follows validated `Link: rel="next"` pages, caps at 10,000 files, and marks capped listings partial. Selection caps now create a skipped record per observed overflow file rather than silently dropping them. A local paginated-server regression test passes. A real repository larger than one page was not available in this pass.
4. **Scan Details had no useful unselected state (moderate).** Replaced ambiguous filename chips with a searchable, newest-first run table showing artifact, verdict, policy, findings, time, and scan ID. The selected scan page explains verdicts and displays repository file coverage, including observed count, skipped items, and per-file results when the backend stored them. All major UI areas were reorganized into task-oriented navigation and clearer workflows; the production build succeeds.

## Measured results

| Area | Result | Evidence / limitation |
| --- | --- | --- |
| Test suite | 34 files passed; 162 tests passed; 2 skipped on two consecutive full runs | `full-suite-rerun-1.raw.txt` and `full-suite-rerun-2.raw.txt`; same counts and no intermittent failures observed. |
| TypeScript | `tsc --noEmit` passed | Current source. |
| Production UI | Vite production build passed; entry bundle 281 kB, gzip 86.3 kB | Current source; output is in ignored `dist/`. |
| UI/API wiring | 55 client routes, 84 declared OpenAPI paths, 17 endpoints and 74 fields checked; no orphan routes or field mismatches | `ui-wiring-check` passed. |
| UI accessibility / budgets | 22 contrast pairs passed; minimum 5.62:1; JS gzip 146,671 bytes under 204,800 byte budget; CSS gzip 9,676 bytes under 30,720 bytes; custom dropdown check passed across 20 files | `check-ui-quality` passed. |
| Static quality | 66 files; 0 circular imports; 0 audited `any` violations; 0 disallowed runtime licenses | `check:quality` passed. |
| Secret scan | 229 tracked/non-ignored files scanned; 0 findings | `check:secrets` passed. PowerShell transcript credential assignments found in older local raw logs were redacted. |
| Real Hub scan | `sshleifer/tiny-gpt2`, pinned revision `5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be`; 6 files scanned, 0 reported skipped, 4 findings; file verdicts included `review` and `unknown` | Run predates the tokenizer and verdict fixes. Independent tree count is 9; the old server did not persist repository coverage on the scan detail. This is not proof the run covered all relevant files. |
| Real model inventory, post-fix selection | 9 observed; 8 selected, 1 explicitly excluded, 0 rejected; all entries have a disposition | Public recursive Hub tree compared to current source selector. It is not a fresh end-to-end scan from the updated backend. |
| Hub AISBOM | CycloneDX 1.6, 6 components, 0 extracted dependencies, 0 OSV matches; Ed25519 evidence signature verified | Real model assessment predates backend fixes; the 6 components correspond to files actually scanned then. |
| OWASP AIBOM Generator | Real Hub run completed; CycloneDX 1.6 and 1.7 schema checks valid; 1 model component; completeness 57.1/100 | Version installed in isolated venv; the tool queried Hugging Face metadata, did not use inference or request model summarization. |
| Project BOM comparison | cdxgen 13.9.0: 404 components, 405 dependency edges, 44.36 s with `--no-recurse`; platform: 476 components, 168 edges, 6 OSV matches, about 82.0 s | Not a precision/recall benchmark: cdxgen was run with recursion disabled; no lockfile-derived adjudicated ground truth. A normalized PURL comparison is in ignored evidence. |
| Local inference | `qwen2.5:1.5b` on localhost returned a real completion | This confirms endpoint availability only. Integrated live red-team assessment was rejected with HTTP 401 because the request had no authorized session; no auth gate was bypassed. |
| Red teaming | Static surface ran on the public model; live run awaited an endpoint. Automated integration test covers completed scoped run against a local mock endpoint. | Integrated live assessment against Ollama is `NOT_RUN`; local model direct inference is not an attack benchmark. |

## NOT_RUN / UNVERIFIED

- A production-process restart and re-run of the corrected model verdict, tokenizer selection, repository-coverage persistence, and live UI/API consistency. The current API process predates the latest server changes.
- Authenticated live red-teaming through the platform against Ollama; attempted API request returned `401 Unauthorized`.
- 500-repository model corpus, broad format strata, independent external byte-count proxy, cold/warm/cached benchmarks, and competitor verdict/adjudication matrices.
- Known-malicious public models, commercial scanner results, full planted-flaw target, Crucible challenges/account, and user-labeled judge calibration.
- 40-repository SBOM corpus, Syft/Grype/Trivy/OSV-Scanner matrix, 20-repository AI ground truth, SPDX 3.0 AI profile, CycloneDX 1.7 platform export, CISA 2026 minimum-element audit, OSV positive controls, determinism/tamper/diff matrix.
- Full archive-member, symlink/junction, path-limit, truncation, and very-large-repository accounting corpus. Repository listing and selection are capped and surfaced, but inaccessible files and upstream-truncated listings still require explicit incomplete status.
- All headline claims from prior reports have not been independently reproduced in this pass.

## Go / no-go

**NO-GO for claiming full industry-grade coverage or competitive superiority.** The UI and source fixes are ready for local verification; release confidence requires restarting the backend and rerunning the real Hub assessment so every listed file receives an explicit outcome, then running authenticated live red-team probes with server-side request accounting. Current sample counts are too small for statistical precision/recall claims.
