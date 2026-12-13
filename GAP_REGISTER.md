# Validation gap register

| Capability / gap | Evidence state | Decision | Next verification |
| --- | --- | --- | --- |
| Hugging Face tree pagination | Local paginated-server regression passes; current selector accounts for a 9-file real repo. | Implemented validated next-link pagination with a 10,000-file cap and partial status. | Scan a real repository spanning multiple pages and confirm API, graph, UI, and bundle counts agree. |
| Tokenizer vocabulary and merge inspection | Post-fix classifier selects `merges.txt`, `vocab.json`, `vocab.txt`; no post-fix full scan yet. | Implemented. | Restart backend, re-scan pinned tiny GPT-2 revision, verify all listed paths in scan details. |
| All Hub formats / archives / formats in plan | Only one small real repo and existing synthetic tests; broad matrix not run. | Keep unsupported formats explicit; do not claim complete coverage. | Build format corpus, enumerate archive members, map each disposition and coverage class. |
| Large Hub tree truncation | Local page traversal covered; real listing over one page not run. | Explicitly mark capped listing partial and list the observed count. | Test against a public >1,000-file model repo and verify page totals/rate limits. |
| Other model scanner comparison | Doctor previously reported native engine plus seven scanner tools available; no shared adjudicated corpus run in this pass. | Tool availability is not equivalent to comparative effectiveness. | Run each installed scanner on same safe synthetic fixtures and adjudicate disagreements. |
| Real live red-team orchestration | Local Ollama inference is real; platform request was 401; test suite uses a local mock endpoint. | No claim of successful live orchestration. | Sign in normally in UI; run a localhost-only, five-request assessment and compare server logs with counters. |
| AI red-team target coverage | No 60-flaw target, vulnerable apps, Crucible, or 2,000 labeled outputs exercised. | NOT_RUN. | Build isolated targets and use authorized free endpoints/data only. |
| AI BOM comparison | Platform, cdxgen, and OWASP generator ran on separate scopes; no grounded 40-repo comparison. | Report raw observations only; no superiority or recall claims. | Run pinned repos against common ground truth and normalize by PURL. |
| Standards completeness | OWASP generator validates CycloneDX 1.6/1.7. Platform Hub BOM signature verified for the prior model; no full CISA/SPDX audit. | NOT_ESTABLISHED for CISA 2026 and SPDX 3.0 AI profile; platform 1.7 export NOT_RUN. | Field-by-field standards review plus signature/tamper/offline verification. |
| Cross-module consistency | UI/API wiring passed. Prior real Hub run had aggregate-verdict and persisted-coverage discrepancies; verdict regression fixed, fresh end-to-end not yet observed. | Re-run after restarting backend. | Compare API, graph, report, evidence bundle, and UI fields for one fresh assessment. |
| Performance | cdxgen and platform project BOM wall times recorded on different generation modes; no controlled cold/warm/cache matrix. | Do not publish comparative performance claims. | Repeat with independent timer, same corpus, settings, cache state, and resource accounting. |

Last updated: 2026-12-13.
