# Future Large-Model Validation Plan

**Status: UNVERIFIED_LOCAL — not executed in this phase.** The current run used only the existing 2.5 MB TinyGPT2 and 520 KB SafeTensors files plus a test-only virtual registry that generates response ranges in memory. No real large model was downloaded or scanned.

## Resource and safety gates

Run on a CI agent or cloud VM with explicit disk and bandwidth capacity. The local phase limits are 100 MB per real model file and 1 GB aggregate, so these commands must not be run on this laptop. Before any remote run, record C: (or the runner volume) free space and model metadata, resolve each repository revision, list exact file paths/sizes, and abort if planned download exceeds the authorized budget. Never load model weights or run model code. Static scans only.

## Candidate repositories to verify at execution time

Repository contents, revisions, shard layouts, access terms, and sizes can change. These IDs are candidates only; verify the live Hub API and pin the resolved commit before use.

| Format / test | Candidate ID | What must be verified before download |
|---|---|---|
| Sharded SafeTensors, 7B class | `mistralai/Mistral-7B-v0.1` | At least 30 weight shards or an index mapping to that many; exact total bytes; current revision; per-file LFS/Xet metadata. |
| Sharded legacy PyTorch `.bin` | `tiiuae/falcon-7b` | `.bin` shard layout and sizes; exact total bytes; current revision; only run on a runner with an explicitly budgeted disk. |
| GGUF, multi-GB | `Qwen/Qwen2.5-7B-Instruct-GGUF` | Select one quantization file from Hub metadata; verify its exact size and repository revision. Do not pull every quantization. |
| ONNX graph | `onnx-community/whisper-large-v3-turbo` | Verify graph file size, external-data references, model revision, and whether the repository is an ONNX export. |

Do not use a candidate if the Hub metadata does not match the format or budget. Add an alternate only after verifying its metadata and access conditions. Do not download more than 10 GB total without fresh explicit authorization.

## Commands and evidence to capture

These are templates for the scale runner after repository IDs and revisions have been verified. Replace each `REVISION` with the pinned commit. Record command, tool versions, machine specs, exact bytes transferred, hashes, coverage class, and exit code under `evidence/runs/<timestamp>/`.

```powershell
# Inspect Hub metadata without downloading model weights.
python scripts/hf_inventory.py --repo mistralai/Mistral-7B-v0.1 --revision REVISION --format json
python scripts/hf_inventory.py --repo tiiuae/falcon-7b --revision REVISION --format json
python scripts/hf_inventory.py --repo Qwen/Qwen2.5-7B-Instruct-GGUF --revision REVISION --format json
python scripts/hf_inventory.py --repo onnx-community/whisper-large-v3-turbo --revision REVISION --format json

# Run only after verifying the planned aggregate fits the approved runner budget.
node node_modules/tsx/dist/cli.mjs scripts/scan-hf-repository.mjs --repo OWNER/REPO --revision REVISION --max-total-bytes 1073741824 --evidence evidence/runs/RUN_ID

# Store the exact source revision, tool versions, reads, skipped bytes, and checksum state.
node node_modules/tsx/dist/cli.mjs scripts/compare-full-vs-range.mjs --real-model evidence/models/MID_SIZE_MODEL --full-scan --range-scan --assert-verdict-equal
```

The two `scripts/*` entrypoints above are future-runner interfaces, not present as production commands in this local checkout. Implement and review them before attempting a real-scale run; do not interpret this plan as evidence those runs occurred.

## Success criteria

- Every file has `FULL`, `STRUCTURAL`, `HEADER_ONLY`, or `NOT_INSPECTED` coverage plus bytes inspected/skipped and a reason. A header-only result never becomes an unqualified `CLEAN` result.
- SafeTensors, GGUF, and graph-only ONNX reads transfer only bounded metadata; PyTorch ZIP reads the central directory and pickle members while skipping tensor storage. Range responses must be exact; redirects must stay within the verified registry/CDN allowlist and DNS addresses must be pinned or rejected.
- Full and range verdicts match on every feasible mid-size conformance artifact. Any mismatch blocks optimization acceptance.
- Report measured bytes fraction, peak RSS, scratch growth, wall time, and verdict per file. Any unknown content hash stays `not_verifiable`; local full downloads must match the live metadata hash.
- Hostile range, redirect, ignored-range, wrong-Content-Range, lying-offset, duplicate-entry, truncation, and cancellation cases return typed failures without hangs or disk growth.

## Local synthetic test already available

The test-only virtual registry reads no large files and allocates only each requested byte range:

```powershell
& .tools\node-v24.24.0\node-v24.24.0-win-x64\node.exe node_modules\vitest\vitest.mjs run src/tests/range_scan.test.ts
```

Its outcomes are `SYNTHETIC`, not real-model scale evidence. Multi-machine throughput remains `UNVERIFIED_LOCAL` even if a later single VM run passes.
