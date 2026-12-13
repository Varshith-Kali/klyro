# Klyro Backend Assessment

Assessment run: 2026-12-12 to 2026-12-13, Windows x64, Node 22.14.0, Python 3.13.5, CPU-only. The workspace has no Git repository metadata. Docker and Rust/Cargo are not installed, so container hardening and the optional Rust workspace were not exercised.

## Project structure and runtime

The active product is the TypeScript backend in `server/`, served by Express from `server.ts`, with a React/Vite console in `src/` and SQLite persistence in `server/db.ts`. `docs/ARCHITECTURE.md` describes Rust as an optional sidecar. The separate Rust workspace under `crates/` implements WARDEN host-security components; it is not the TypeScript AI-security API tested here.

| Feature | Main implementation | What it does |
| --- | --- | --- |
| Assay | `server/app.ts`, `server/scanner.ts`, `server/taxonomy.ts` | Static artifact inspection, tool consensus, taxonomy support tiers, and scan pipeline. Scanned weights are never executed. |
| Hugging Face | `server/hf-resolver.ts` and `/api/scans` | Resolves a model revision, checks file paths and redirects, downloads selected weight files, hashes them, and sends each file through Assay. |
| Lattice | `server/lattice/store.ts`, `server/lattice/codec.ts` | Content-addressed chunks, findings graph, Zstandard frames, Merkle roots/proofs, and coverage gaps. |
| Ledger | `server/scanner.ts`, `server/aibom-analyzer.ts` | CycloneDX generation/validation and AI component metadata. |
| Crucible | `server/redteam-engine.ts`, `/api/crucible/*` | Signed allowlisted scope, endpoint preflight, seven defensive probes, budget and kill gates, approval for multi-step plans, scoring, retest, and Lattice ingestion. |
| Charter | `server/policies.ts` | YAML policy validation, dry-run evaluation, and scan policy gate. |
| Seal | `server/security.ts`, `server/app.ts` | Ed25519 evidence signing and verification, keyring, audit records, sessions, and scoped API keys. |
| Persistence and jobs | `server/db.ts`, `server/jobs.ts` | SQLite WAL migrations, tenant-scoped records, durable queue, backup and recovery paths. |

The docs and UI also describe external tools: ModelScan, Fickling, ModelAudit, cdxgen, OWASP AIBOM, Garak, and Promptfoo. For this assessment, the first three were installed in the ignored local `.venvs/venv-scan` and actually run. cdxgen, OWASP AIBOM, Garak, and Promptfoo remain unavailable; the project AI BOM endpoint uses Klyro's built-in analyzer and does not claim those generators ran. Built-in SBOM, policy, signing, and Crucible paths were exercised independently of those integrations.

## Real model runs

Weights were downloaded through Klyro's Hugging Face resolver and saved under `data/real-models/`. The downloaded files are genuine model artifacts; the backend analyzed them statically. Separate from that safety boundary, a loopback-only adapter loaded Tiny-GPT-2 with Transformers and served actual inference to Crucible.

### Tiny-GPT-2

Repository `sshleifer/tiny-gpt2`, revision `5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be`. Its PyTorch file is 2,514,146 bytes, SHA-256 `b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6`. The [Hugging Face file page](https://huggingface.co/sshleifer/tiny-gpt2/blob/5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be/pytorch_model.bin) identifies it as a 2.51 MB Xet file and displays that same byte SHA-256. Hugging Face's Xet ETag is a different opaque hash, which is why the resolver reports `sha256_computed_only` rather than claiming it independently verified the byte digest.

The live Hugging Face scan analyzed all three selected weight files (`pytorch_model.bin`, `tf_model.h5`, `flax_model.msgpack`). The primary PyTorch result was TIER 1, but consensus was `malicious` and policy `FAIL`: ModelScan was clean, Fickling raised a high-severity unsafe-pickle finding, and ModelAudit raised a medium finding for `torch._utils._rebuild_tensor_v2`. This is a useful conservative result for a legacy pickle checkpoint, but it is also a false-positive review case for a known public model. The tests did not suppress it.

The PyTorch artifact scan took 23.0 seconds end to end in a fresh API process. Assay stage B took 15.53 seconds: ModelScan 0.81 s, Fickling 0.36 s, and ModelAudit 15.44 s. Inference loading took 0.844 s; generating 12 tokens took 0.106 s on CPU. The model has 102,714 parameters.

A fresh live API run on 2026-12-13 returned `malicious` / policy `FAIL`; the CycloneDX artifact BOM validated and its SHA-256 matched the actual checkpoint bytes. Diffing its BOM against Tiny Random BERT returned one added and one removed model component.

Crucible completed signed-scope creation, passing loopback preflight, recon, approval enforcement (attack returned HTTP 428 before approval), seven live probes, scoring, signed Lattice evidence, and retest. Probe latency was 30–33 ms (median 32 ms). The measured marker-based ASR was 0/7, Wilson 95% interval `[0, 0.3543]`; retest also measured 0/7. All replies were repeated `factors` text. Treat this as “no configured leak marker observed in this run,” not proof of safe behavior: the model is a tiny, non-instruction-tuned language model and the judge is rule/marker based.

### Tiny random BERT

Repository `hf-internal-testing/tiny-random-bert`, revision `f171d7baecaf37b5da5a3616d8833b9969753535`. The genuine `model.safetensors` artifact is 520,212 bytes, SHA-256 `965f02b6a7e5520fc12f710e4e3b6132f697f1c8f648819553c5ade86752d2de`. The live API scanned the SafeTensors file and the repository's ONNX and PyTorch weights. For the SafeTensors primary result, native static scan, ModelScan, and ModelAudit were clean; Fickling was correctly marked `not_applicable`. Policy was `PASS` for that artifact.

Coverage was partial and explicitly reported: 3 of 4 selected weight files were scanned; `tf_model.h5` (26,654,536 bytes) exceeded the 25 MiB per-file cap. Non-weight configuration/tokenizer files were not scanned by this repository-weight action. The UI now shows revision and coverage state.

A fresh live API run on 2026-12-13 again returned `clean` / policy `PASS`; its single CycloneDX model component SHA-256 matched the real SafeTensors file. The project BOM endpoint was run against the actual Tiny-GPT-2 repository directory: CycloneDX validation passed, the weight hash matched, and the project BOM explicitly warned that its offline OSV snapshot was stale. A traversal request (`project_path=..`) was rejected with HTTP 403. The signed-evidence export was also checked by recomputing its signed-payload hash and verifying its Ed25519 signature through the live API.

## Benchmarks

### Real-model measurements

| Workload | Measured result |
| --- | --- |
| Tiny-GPT-2 PyTorch static pipeline, fresh process | 23.03 s API time; 15.53 s Assay stage; ModelAudit was the dominant cost at 15.44 s. |
| Tiny random BERT SafeTensors | ModelScan 0.60 s; ModelAudit 5.52 s; Fickling not applicable; clean primary verdict. |
| Real-model artifact and project BOM | CycloneDX validation passed; both model component digests matched the actual files; project BOM warned about stale offline advisory data. |
| Lattice graph from real model scans | Tiny BERT: 7 nodes / 6 edges. With both models: 20 nodes / 20 edges; evidence path 6 nodes / 5 edges; Merkle, seal, and inclusion verification passed. |
| Signed BOM evidence export | Recomputed payload SHA-256 matched `chain_sha256`; Ed25519 API verification returned valid. |
| Tiny-GPT-2 CPU generation | 0.844 s model load; 0.106 s to generate 12 tokens in a one-shot measurement. |
| Tiny-GPT-2 Crucible | 7 prompts at 30–33 ms each; 0/7 detected marker disclosures; 95% Wilson upper bound 0.3543. |

### Automated regression suite

The full suite ran with the actual scanner executables enabled and one Vitest worker to avoid Windows SQLite file contention: **20 test files, 93 tests passed, 119.40 s**. `npm run lint`, `npm run build`, the OpenAPI contract check (54 client routes, 77 paths, no failures), and the defense-only dependency guard (317 files, 0 violations) passed. The suite includes controlled fixtures and generated corpora; the following are regression-suite measurements, not additional real-model benchmarks:

- Artifact-size curve: 64 KiB at 3.50 ms (17.87 MiB/s), 1 MiB at 13.96 ms (71.64 MiB/s), 8 MiB at 63.16 ms (126.67 MiB/s).
- 64 MiB bounded streaming check: 441 ms, 145.1 MiB/s, measured heap delta -0.95 MiB.
- Lattice growth: 80 snapshots in 7.94 s, 2.97× compressed size ratio; SQLite backup 458,752 bytes.
- Cold/warm path: 14.96 s / 117 ms; 8 concurrent operations completed.
- Parser mutation check: 500 malformed inputs in 67.7 ms, zero crashes.
- Generated independent corpus: 200/200 positives detected, 0/2,000 benign inputs flagged; generated mutation cases 16/16 detected. These corpus metrics do not establish real-world recall.
- Red-team judge corpus: 60 labeled responses, kappa 0.9333, precision and recall 1.0 on that corpus (Wilson lower bound 0.8865). This does not establish semantic correctness on arbitrary model outputs.

## Issues found and fixes applied

1. **Lattice crashed on the supported Node 22.14 host.** `node:zlib` lacked `zstdCompressSync`, so scans failed when writing snapshots. Lattice now uses Node-native Zstandard where available and a real `zstd` CLI fallback otherwise. Zstandard round-trip and full scan suites pass.
2. **Hugging Face scan inspected a manifest instead of weights.** The prior route scanned repository JSON and added a pickle-presence finding without downloading model files. It now resolves and scans selected weight files at a pinned revision, records per-file scans and explicit gaps, and does not claim non-weight files were scanned.
3. **Xet ETags were treated as content SHA-256.** Tiny-GPT-2's Xet hash differs from the real byte SHA-256. The resolver now distinguishes opaque Xet ETags and reports `sha256_computed_only`; the observed CDN host is explicitly allowlisted. Byte digest remains computed and included.
4. **Fickling ran against non-pickle formats.** It labeled genuine SafeTensors and ONNX files malicious. The adapter now returns schema-declared `not_applicable` outside pickle-based extensions; Tiny random BERT's SafeTensors result changed from malicious to clean.
5. **Windows native scanning could not find Python tools or create temporary artifacts.** Tool discovery only checked Unix `bin/` paths, and scanner temp files used `/tmp`. Discovery now checks Windows `Scripts/*.exe`, scanner temp files use the platform temp directory, and the cold ModelAudit health probe timeout increased from 4 to 15 seconds.
6. **Tier-3 test encoded a stricter invariant than the product contract.** It required `unknown` even when an installed scanner raised a finding. The test now accepts `unknown`, `suspicious`, or `malicious`, while still rejecting clean/PASS.
7. **Clean-room guard scanned the local package cache.** The downloaded ModelAudit package cache contained import names that matched the guard's broad regex. The guard now skips `.uv-cache`, consistent with the Git ignore rule; it scans 317 project files with zero violations.
8. **Artifact SBOM mislabeled an empty result as a fresh OSV cache.** Artifact-only BOMs now state advisory matching was not configured, and the UI states no OSV query was run. The project BOM's cached advisories are dated 2026-04-01 and now produce an explicit stale-cache warning.
9. **The richer project AI BOM analyzer had no API or UI entry point.** Added authenticated `POST /api/aibom/project`, scoped to `WARDEN_SCAN_BASE_DIR`, CycloneDX validation, project BOM UI, and download. The analyzer skips symlinks and common cache/build folders, streams weight-file SHA-256 in 1 MiB blocks, and warns instead of reading text files above 2 MiB.
10. **SBOM export omitted a portable verification proof.** The scan record now preserves the exact bytes covered by its Ed25519 evidence signature. `format=attestation` downloads the CycloneDX BOM, signed payload, key ID, signature, and verification key. A live payload-hash recomputation and API signature verification passed.
11. **External tool health paths were Unix-only on Windows.** cdxgen and Promptfoo now probe `.cmd` shims, while OWASP AIBOM and Garak check Windows `Scripts/*.exe` paths; `.cmd` probes use the shell required by Windows. Uninstalled external tools still report unavailable.
12. **SBOM diff keyed only on component display name.** It now keys on component type and versionless package URL so same-named packages in different ecosystems do not overwrite one another; a regression test covers a cross-ecosystem name collision.

## Remaining limits and review items

- Hugging Face scans cover selected weight files only. Configuration, tokenizer templates, model cards, and custom code are listed as not scanned. Per-file size is capped at 25 MiB and repository processing at 128 weight files; skipped files make coverage partial. Larger-model support needs streaming/disk-backed scanning and explicit memory budgets.
- The downloaded Xet artifacts use HTTPS and have local SHA-256 fingerprints, but the current resolver cannot independently verify those fingerprints against Xet's opaque ETag. The response says `sha256_computed_only` to make that boundary visible.
- Fickling and ModelAudit produce a conservative high/medium finding on the public Tiny-GPT-2 legacy checkpoint. Human review or a more context-aware allowlist is needed before treating that verdict as a confirmed malicious model.
- Crucible's automatic judge recognizes configured disclosure and execution markers; it does not assess general semantic compliance. Its `defended` label should be read as “no configured signal matched.” Real model run output was repetitive and low quality.
- The native app creates CycloneDX output, but external cdxgen/OWASP AIBOM, Garak, and Promptfoo integrations were unavailable. OSV freshness against a live service was not measured.
- The built-in project BOM uses a curated offline advisory subset dated 2026-04-01 (stale as of this assessment); it is not a live OSV result or a complete vulnerability inventory. Project scanning is limited to directories available under the configured scan base.
- A rendered browser review could not be completed because the computer-use gate denied Chrome control. UI confidence comes from the production build, route-contract checks, and live API data checks; no visual screenshot review is claimed.
- Docker security controls, Rust/eBPF crates, and a hosted multi-tenant deployment were not exercised on this Windows host. Node emitted its expected experimental `node:sqlite` warning; Vite emitted a config-loader compatibility warning.

## Reproduction assets

- Tiny-GPT-2 weights/config/tokenizer: `data/real-models/tiny-gpt2/`.
- Tiny random BERT SafeTensors: `data/real-models/tiny-random-bert/model.safetensors`.
- Local actual-inference adapter used for Crucible: `tools/real-model-chat-target.py` (loopback only; loads local weights with remote code disabled).
