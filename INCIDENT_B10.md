# Incident B10: Scanner Input Loaded for Red-Team Inference

**Status:** Contained; preventive controls are being added on `codex/trust-and-capability-foundation`.

## What happened

During an earlier local assessment, the Tiny-GPT-2 file under `data/real-models/tiny-gpt2/` was used as an inference target after its static scan. `tools/real-model-chat-target.py` called `AutoTokenizer.from_pretrained()` and `AutoModelForCausalLM.from_pretrained()` on the local directory with `local_files_only=True`, `trust_remote_code=False`, and `use_safetensors=False`. The assessment report records that this adapter served a Crucible run over loopback and that model inference occurred. The model weights were about 2.5 MB.

This crossed the explicit boundary that scanner-input artifacts must never be loaded, deserialized, imported, or executed. `trust_remote_code=False` did not make PyTorch pickle deserialization safe. The artifact was flagged by Fickling and ModelAudit for tensor-rebuild globals, so this was a real risk-bearing input, not a synthetic fixture.

## Impact and evidence limits

- The artifact was deserialized into a Transformers/PyTorch model in the same assessment environment that held the repository and local tools.
- The adapter bound to loopback and used the model as a red-team target. No evidence shows arbitrary code execution or persistence, but the unsafe deserialization path means execution cannot be ruled out from the existing records.
- The old red-team result and inference measurements are not accepted as evidence that the no-load requirement was satisfied. No scanner verdict was changed by this incident report.
- Supporting historical evidence: local `evidence/ASSESSMENT.md`; adapter source removed in this branch. The specific invocation transcript was not retained, so details not present in the report are marked unknown.

## Root cause

The red-team implementation treated a small local model as a convenient target and did not distinguish an Ollama-served target from a scanner-input artifact. The harness accepted an arbitrary local model directory and invoked Transformers in-process. Review and CI did not prohibit model-loading APIs.

## Corrective actions

1. Removed `tools/real-model-chat-target.py`; no repository utility may load scanner-input artifacts.
2. Added an AST-based CI check for dangerous model and pickle loaders, with one narrow, reviewed allowlist entry for the regression test that proves the guard works.
3. Added an irreversible Python audit hook to the persistent scanning worker. It aborts on `pickle.find_class` and imports of PyTorch, TensorFlow/Keras, Transformers, ONNX Runtime, and Joblib.
4. Added a regression test using an in-memory harmless pickle marker and a blocked model-runtime import. The test verifies the CPython `pickle.find_class` event and that the hook raises before global resolution.
5. Ollama serving a GGUF target through the signed localhost red-team gate is the sole approved model-execution path. Local scanner inputs remain static-only.
6. Any request to run a target loaded from a file under test is out of policy and must be rejected.
