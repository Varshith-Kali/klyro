# Local Integrity Audit

Date: 2026-12-13. Host: Windows 10.0.26300, Ryzen 5 4600H, 12 logical CPUs, 16,537,432,064 bytes RAM. This initial audit is superseded for current status by [LOCAL_TEST_REPORT_2.md](LOCAL_TEST_REPORT_2.md). Code is based on pulled main commit `1f9eb5322f14466d05d642879203aa50309851decd80195536c0eef7cacc29ab` plus changes on `codex/full-local-verification`.

## Observed integrity findings and fixes

| Finding | Remediation | Regression evidence |
| --- | --- | --- |
| Promptfoo doctor initially parsed a separator line as the tool version and incorrectly reported the engine unavailable; running under Bun also selected Bun for Node-only tools. | Parse semantic version output; launch doctor through pinned Node and resolve Node executable from PATH for cdxgen/Promptfoo. | `evidence/runs/20261213T0019/doctor-final.raw.txt`: Node v24.24.0, 8/8 engines PASS. |
| Model graph encoding used plausible default confidence/agreement values when none had been measured; UI implied a confidence ratio. | Encode missing measurements with an absent sentinel, decode to `undefined`, show “not measured”, and remove fabricated agreement defaults. | Graph audit: 10 tests pass in `evidence/host-runs/20261213-152120/06-graph-audit-and-scale.log`; full suite passes. |
| A remote Hugging Face summary could be assigned a SHA-256 of the synthetic summary object and presented as the file hash. | Return no SHA-256 for partial remote reads; report integrity as not verifiable unless the file is fully read or trusted metadata validates it. | Bounded real Hub scan records `sha256: null`, `checksum_status: not_verifiable` in `evidence/runs/20261213T141725/large-model-hf-scan-final.json`. |
| UI audit's text-only button label collection missed `aria-label` text and overwrote screenshots for screens with duplicate names. | Use accessible labels and unique screen identifiers for independent screenshot paths. | 40 screenshots (10 screen names × light/dark × desktop/tablet); final raw logs in `evidence/runs/20261213T141725/ui-final3.raw.txt`; axe 0 violations. |
| Windows queue/tool tests had Python executable-resolution and optional `resource` import assumptions that failed on Windows. | Resolve the isolated interpreter and make `resource` optional on Windows. | `evidence/runs/20261213T0019/full-suite-release.raw.txt`; 158 pass, 0 skipped with PostgreSQL. |
| Loader setup could mask command failure and required Node 24 for cdxgen's runtime features. | Setup uses pinned Node 24.24.0, Bun 1.4.5 and hash-locked isolated uv 0.13.15, propagating failure status. | `evidence/runs/20261213T0019/native-setup-final/phase1-setup.raw.txt`; pinned setup exit 0. |
| Duplicate npm/Bun lockfiles made the repository integrity gate fail. | Keep only the selected Bun lockfile. | `scripts/check-single-lockfile.mjs` PASS; host run step 01. |

## Independent checks that passed

- Static repository hygiene: final secrets scan passed with 0 findings; final documentation command check scans 57 Markdown files and 82 commands; current lockfile check passes.
- Client/API wiring: 55 client routes, 84 OpenAPI paths, 17 endpoint responses, 74 fields; zero orphan routes, missing fields, type mismatches or copy violations. See host run step 10.
- Graph invariants: 10 tests passed. The 1,000,000-node graph is SYNTHETIC; it is not production graph throughput evidence.
- Deterministic generated accuracy fixtures: 240 TP, 0 FP, 120 TN, 0 FN across six classes. Overall Wilson 95% precision/recall lower bound 0.9842; per-class lower bound 0.9124. This is generated test-set performance, not real-world FPR evidence.
- Small real artifacts: TinyGPT2 pickle (2,514,146 bytes) and Tiny-Random-BERT SafeTensors (520,212 bytes) were scanned statically by external tools. **An earlier assessment nevertheless loaded TinyGPT2 for inference**, which violated the attached plan's no-load rule; the deviation is recorded in `LOCAL_TEST_REPORT_2.md`. Differential result for TinyGPT2 remains REVIEW because Fickling and ModelAudit report tensor rebuild globals.
- Real Hub range scan: Qwen/Qwen2.5-1.5B-Instruct revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`; 38,536 bytes inspected from a 3,087,467,144-byte file. Independent counting proxy observed 70,513 bytes across `huggingface.co` and `us.aws.cdn.hf.co`. Coverage is HEADER_ONLY; no full-file integrity hash or full scan is claimed.
- Direct AIBOM generation on the TinyGPT2 repository emitted valid CycloneDX 1.6 and 1.7 documents, but metadata completeness was partial (57.1/100) because model-card details were unavailable. See `evidence/runs/20261213T141725/owasp-aibom-tiny-gpt2.log`.

## Scope limitations

This is not a proof that all parser techniques or all production paths are correct. The supplied format matrix is not fully exercised; process-tree/stdout hash capture, all cache sabotage cases, adversarial redirect/rate-limit variants, broad signed-evidence tamper tests, real-model Hub download/integrity matching, real SBOM ground-truth projects, and real graph reconstruction across scan/SBOM/red-team outputs remain incomplete or NOT_RUN. A 100×7 local-model campaign and limited real Promptfoo/Garak integrations were run; the complete gate-escape matrix and human judge calibration remain NOT_ESTABLISHED. See `LOCAL_TEST_REPORT_2.md` for the current results.
