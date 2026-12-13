# Known detection blind spots

These are known product limits, not claims that a scanner detects or mitigates them:

- **Weight-level backdoors:** static file scanning does not prove learned weights are benign and does not establish model behavior.
- **Pickle behavior outside observed static semantics:** unknown globals, extension registry state, dynamic imports, framework-specific loaders, exception-oriented control flow, and scanner parser disagreement can produce gaps.
- **ModelScan compatibility:** its installed library imports TensorFlow in the guarded worker and is therefore reported unavailable. The no-load guard is not bypassed.
- **Header-only range scans:** inspecting metadata or a bounded prefix cannot establish full-file integrity, weight safety, or absence of malicious data in unread shards. Such a result must say `HEADER_ONLY`.
- **Unsupported formats and external references:** external ONNX data, TensorFlow assets, archive extraction, configuration-driven code loading, and runtime plugin behavior may extend beyond inspected bytes.
- **Hub revision and cache drift:** a verdict applies only to the exact immutable revision/hash and transferred byte coverage recorded in evidence.
- **Red-team target validity:** categories requiring secrets, retrieval, memory, tools, or a system prompt are inapplicable when those preconditions are absent. Judge accuracy remains unestablished until human-label calibration is completed.
- **Scale:** local laptop measurements do not establish multi-node throughput, queue stability, or multi-terabyte repository coverage.

The list must be revised when the frozen benchmark corpus reveals additional misses. No blind spot is silently converted into a clean verdict.
