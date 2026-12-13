# Detection benchmark protocol (pre-registered)

**Version:** 0.1  
**Status:** protocol frozen before any Phase B corpus run; **no benchmark results are published by this protocol**.  
**Execution status:** NOT_RUN.  
**Safety boundary:** scanner inputs are never loaded, unpickled, imported, or executed. Positive controls use static harmless-marker byte streams. Runtime model targets, if ever used in governed red-team work, must be separate Ollama-served GGUF targets.

## Research basis

The corpus design includes opcode and context-aware attack families discussed in [PickleBall (ACM CCS 2025)](https://www.cs.columbia.edu/~junfeng/papers/pickleball-ccs25.pdf), [ShadowPickle (arXiv:2607.17503)](https://arxiv.org/abs/2607.17503), [SafePickle (arXiv:2602.19818)](https://arxiv.org/abs/2602.19818), [DITTO (arXiv:2610.10735)](https://arxiv.org/abs/2610.10735), and [The Art of Hide and Seek (arXiv:2508.19774)](https://arxiv.org/abs/2508.19774). Reported results from those studies are not platform results and are not imported into this report.

## Units and labels

- **Unit of analysis:** one independently constructed specimen family. Protocol/opcode variants from one template remain one cluster; they are not counted as independent families.
- **Specimen labels:** `REAL_MODEL`, `REAL_TOOL`, `SYNTHETIC`, `FIXTURE`, `GENERATED`.
- **Modes:** `COLD`, `WARM_WORKER`, `CACHED`; caches are cleared or held constant as declared.
- **Mandatory record fields:** `capability_id`, `unit_of_work`, input size, label, mode, engine/version, specimen-family ID, expected label, returned status, findings, wall time, worker CPU time when available, RSS when available, exit/error code, raw transcript path, and independent-confirmation method.
- A performance result requires at least 30 independent specimens for the declared capability and mode. Repeated runs on one specimen may estimate timing variance but do not increase coverage N.
- Each timing headline is independently checked outside the platform using a PowerShell stopwatch/process counter or a byte-counting HTTP proxy. Without that second measurement, the result is `UNCONFIRMED`.

## Outcomes

For each scanner and specimen family, report three layers separately:

1. **Judgment availability:** whether the engine returned a usable verdict. `tool_unavailable`, timeout, malformed output, and unsupported format are unavailable judgments, never clean.
2. **Conditional correctness:** compare the verdict with the frozen family label only when a usable judgment exists. Unknown/ambiguous labels remain excluded and counted.
3. **Composition:** compare each individual scanner with consensus, reporting incremental family coverage, failures recovered, disagreement, and false alerts added. Consensus cannot upgrade an unavailable or unsupported result to clean.

Use family-cluster bootstrap confidence intervals, resampling families rather than generated variants. Freeze the corpus manifest, split, scanner versions, thresholds, and analysis script before evaluating the sealed TEST split. Any threshold or code change after DEV results requires a new frozen manifest and a new holdout.

## Corpus plan

DEV and sealed TEST manifests must be SHA-256 pinned, disjoint by family, and versioned. Planned classes:

- Plain and indirect pickle execution primitives; `GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `BUILD`, `INST`, `NEWOBJ`, extension and persistent-ID opcodes.
- Memoization, stack manipulation, nested/chained payloads, obfuscated module/name construction, protocol variations, malformed and exception-oriented control flow, and split-pickle layouts.
- Archive duplicate members, central/local header mismatch, traversal names, oversized expansion, and truncation.
- Keras Lambda/config code, TensorFlow graph operators, ONNX custom operators/external-data paths, GGUF templates, SafeTensors header/offset abuse, configuration-driven code references, and MCP/agent tool poisoning.
- Benign controls across formats, model sizes, revisions, and popularity; each is a distinct repository/revision specimen, not a copy or repeated range read.

At least 40 independent families per major class will be sought where the public literature provides implementable families. Otherwise report `INSUFFICIENT_EVIDENCE` for that class. Public artifacts must be revision-pinned, license-checked, and scanned only within the defined download/range budget. For large models, use HTTP range reads and byte-counting proxy evidence; header-only inspection is always labeled `HEADER_ONLY`.

## Run budget and release rule

No full large-model downloads. For any future public Hub run: at most 50 MB per model and 500 MB total transferred, verified by the proxy. A run exceeding either cap is rejected before transfer. No scanner threshold is tuned against sealed TEST data. Publish all failures, disagreements, exclusions, and unsupported cases.

## Reproduction

There is currently no valid end-to-end `bench public` implementation. Until one is implemented, pinned, and independently checked, this section is **NOT_RUN** and no Phase B performance or detection-quality claim is authorized. The current one-file TinyGPT2 smoke scan is not a benchmark.
