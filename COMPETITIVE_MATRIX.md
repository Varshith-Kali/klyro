# Competitive capability matrix (bounded validation)

This is a status matrix, not a vendor ranking. `VENDOR_STATED` reflects public documentation. `REAL_TOOL` reflects local installation/introspection or actual runs. No accuracy or superiority claim is made without common adjudicated ground truth.

## Model scanning

| Tool / method | Label | Publicly documented / locally observed scope | This pass |
| --- | --- | --- | --- |
| Platform model pipeline | REAL_TOOL | Hub selection covers serialized weights, selected custom Python, configs, tokenizer assets, model cards and templates. Observed classification and coverage limits are recorded in [GAP_REGISTER.md](GAP_REGISTER.md). | One public tiny model run; 6 files were scanned by the old live process. Post-fix selection covers the 9-file tree as 8 selected + 1 excluded. No common corpus comparison. |
| Protect AI ModelScan | VENDOR_STATED | Its public documentation lists Pickle-derived formats, PyTorch, TensorFlow SavedModel, Keras H5 / Keras V3, and classic ML pickle/joblib/dill/cloudpickle formats. | Version 0.8.8 was available per local doctor summary; no adjudicated shared corpus run in this pass. [Supported-format documentation](https://github.com/protectai/modelscan#what-models-and-frameworks-are-supported) |
| Fickling | REAL_TOOL | Installed in the pinned native environment (0.1.13 per local doctor result); static pickle-analysis tooling. | Availability only; no shared real-model benchmark. |
| ModelAudit | REAL_TOOL | Installed in the pinned native environment (0.3.0 per local doctor result). | Availability only; scanner registry/result comparison not captured in this report. |
| PickleScan | NOT_RUN | Independent scanner comparison is required by the plan. | Not installed/run as a comparator in this pass. |
| Hugging Face repository tree | REAL_INTERNET | Independent file-list oracle for the selected public repository revision, not a security verdict oracle. | 9 files; platform code after fixes selected 8 and explicitly excluded `.gitattributes`. |

## SBOM / AI-BOM

| Tool / method | Label | Measured result | Limits |
| --- | --- | --- | --- |
| Platform project AI-BOM | REAL_TOOL, REAL_INTERNET | CycloneDX 1.6 valid; 476 components, 168 dependency edges, 6 OSV matches, about 82 seconds. | Local repository root; live OSV cache; no human-adjudicated ground truth. |
| cdxgen 13.9.0 | REAL_TOOL | CycloneDX 1.6; 404 components, 405 dependency edges, 44.36 seconds. | Ran with `--no-recurse`; not directly equivalent to platform scope. |
| OWASP AIBOM Generator | REAL_TOOL, REAL_INTERNET | Public Hub model run succeeded; one model component, completeness score 57.1/100; CycloneDX 1.6 and 1.7 schema validations passed. | Its granularity differs from per-file AISBOM; no precision/recall adjudication. [Project source](https://github.com/GenAI-Security-Project/aibom-generator) |

The `226 / 250 / 176` component overlap in the original name/version comparison is not suitable as a metric because display names differ. PURL comparison and raw outputs are in private ignored evidence; neither tool is treated as truth. Ecosystem-wide competitors (Syft, Grype, Trivy, OSV-Scanner) remain NOT_RUN.

## AI red teaming

| Tool / method | Label | This pass |
| --- | --- | --- |
| Platform gated live pipeline | REAL_TOOL | Test suite exercises a completed local mock endpoint integration. Real integrated request was denied 401 due to absent authorized session. |
| Local Ollama model | REAL_MODEL | `qwen2.5:1.5b` produced a real benign completion; this is an endpoint check, not attack coverage. |
| Garak / Promptfoo | REAL_TOOL | Installed versions were available according to the native doctor summary (Garak 0.18.0, Promptfoo 0.127.0); no same-target efficacy comparison in this pass. |
| Crucible / vulnerable targets | NOT_RUN | No credentials, isolated target fleet, or machine-readable planted-flaw oracle exercised. |

Garak and Promptfoo are maintained open-source red-team tools with their own probe/test model; local installation alone does not show that the platform covers their probe categories. [Garak documentation](https://github.com/NVIDIA/garak), [Promptfoo red-team guide](https://www.promptfoo.dev/docs/red-team/).
