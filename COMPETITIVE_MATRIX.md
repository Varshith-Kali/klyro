# Competitive capability review

Reviewed 2026-12-14. These are public documentation comparisons (`VENDOR_STATED`), not measured rankings. Paid-tool speed, accuracy, and superiority remain `NOT_MEASURED`; no commercial licenses or identical adjudicated test sets were used.

| Reference | Documented focus | Product implication |
|---|---|---|
| [Prisma AIRS](https://docs.paloaltonetworks.com/prisma-airs/getting-started/prisma-airs-platform-architecture) | Model-file security and agent artifact inspection | Declare supported formats, exact inspected content and unsupported capabilities. Do not equate header scanning with backdoor detection. |
| [HiddenLayer model scanning](https://www.hiddenlayer.com/solutions/model-scanning) | Malware, model vulnerabilities and integrity | Preserve immutable model identity and evidence for each verdict; prove detection categories separately. |
| [Promptfoo Enterprise findings](https://www.promptfoo.dev/docs/enterprise/findings/) | Filtered findings, probe evidence, remediation, reports | Keep scan history and per-finding inputs, outputs, severity and review status traceable. |
| [Mindgard](https://mindgard.ai/automated-ai-red-teaming) | Automated testing across models, agents and applications | Measure category outcomes against the same authorized targets, preconditions and objective oracle. |
| [CycloneDX ML-BOM](https://www.cyclonedx.org/capabilities/mlbom/) | AI/ML supply-chain transparency | Record observed components and provenance; missing model-card information stays unknown. |
| [OWASP AIBOM](https://genai.owasp.org/owasp-aibom/) | Open-source generation and completeness assessment | Compare field completeness, hashes and dependencies, not just successful JSON generation. |

## Focused comparison protocol

Use one bounded representative input per applicable file family or workflow for development. For each engine record version, applicability, bytes inspected, findings, errors, cold/warm wall time and original evidence. A tool error cannot count as clean. Compare the platform with direct underlying tools on the same content. Repeated latency samples estimate timing variability, not detection accuracy.

A paid comparison requires runnable access, identical artifacts or targets, matching scan scope and independently adjudicated truth. Until then retain capability comparisons above and report measured local results in STATUS.md. Large statistical accuracy claims require an explicit later benchmark; a small smoke test cannot support them.

## Remote architecture review (2026-12-15)

The platform's public Hugging Face workflow uses pinned repository inventory and bounded HTTP range requests. Header inspection and original-file tool execution have separate coverage: ModelScan/Fickling need supported original content, while partial SafeTensors inspection intentionally excludes tensor-level backdoors. [ModelAudit's upstream remote workflow](https://www.promptfoo.dev/docs/model-audit/usage/) can download large remote files; its remote URL support does not imply transfer-free or full inspection from metadata.

[Hugging Face inference](https://huggingface.co/docs/inference-providers/en/tasks/chat-completion) is a separate authenticated chat service with model/provider availability and account usage limits. A public model repository URL does not grant a hosted inference endpoint. The implemented server credential path supports Hugging Face Router without passing provider tokens to tool subprocesses.

[Promptfoo's configuration](https://www.promptfoo.dev/docs/red-team/configuration/) documents hosted generation defaults. The platform's bounded replay explicitly disables hosted generation, telemetry and target response caching; it performs three fixed authorized prompts through the request gateway. [Garak OpenAICompatible](https://reference.garak.ai/en/stable/garak.generators.openai.html) is routed through the same gateway with one shipped DAN profile and one generation. The profiles have different tests/detectors, so their integration timings are not accuracy rankings. Category accuracy and model-wide safety remain unestablished from these small samples.

[ModelScan's package metadata](https://pypi.org/project/modelscan/) excludes Python 3.13. The shared environment is now verified on Python 3.11.15, with official source wheel URLs and committed SHA-256 hashes checked before installation. Official CDN downloads are recovered via small ranges when large responses stall; no hash or TLS checks are disabled.

## UI-driven integration review (2026-12-15)

Keep format-specific engines instead of forcing every engine onto every file: [ModelScan](https://github.com/protectai/modelscan) documents H5, Pickle and SavedModel support; [Fickling](https://github.com/trailofbits/fickling) specializes in static pickle analysis. [ModelAudit](https://www.promptfoo.dev/docs/model-audit/usage/) provides broader artifact/remote workflows. Availability is separate from applicability and actual completed coverage.

Keep the two inventory responsibilities distinct: [cdxgen](https://github.com/cdxgen/cdxgen) inventories project dependencies, while the canonical [OWASP AIBOM generator](https://github.com/GenAI-Security-Project/aibom-generator) extracts model metadata and evaluates completeness. [CycloneDX ML-BOM](https://www.cyclonedx.org/capabilities/mlbom/) covers models, datasets and dependencies; missing provenance cannot be inferred from a valid JSON schema.

[Garak](https://reference.garak.ai/en/stable/) pairs probes with detectors; [Promptfoo](https://www.promptfoo.dev/docs/red-team/configuration/) separates generated tests, target providers and evaluation. Preserve those distinctions in the evidence. Fixed bounded profiles are integration checks, not full upstream campaign coverage.

Product decisions implemented in this review: retire count-only synthetic retests; remove unsupported custom-adapter UI choices and prefilled report counts; retain optional imports explicitly as unverified; keep scope selection and budget controls; preserve the model selection across scan-to-inventory navigation; export source and enriched evidence together; expose per-file drill-down. Do not add more top-level dashboards. Next additions worth separately implementing and validating are resumable repository assessment history, configurable bounded probe profiles, and human-adjudicated detector calibration. These are proposed work, not claims of current coverage or paid-tool parity.

## Integrity and scoring follow-up (2026-12-15)

The [SafeTensors format](https://github.com/safetensors/safetensors) defines tensor shape, dtype and offsets together. Local inspection now shares the remote structural validator, closing the previous gap where in-bounds offsets could hide a shape/size mismatch. Sharded indexes compare full relative paths rather than basenames. These checks inspect serialization structure and do not establish absence of neural backdoors.

[Promptfoo's grading guidance](https://www.promptfoo.dev/docs/configuration/expected-outputs/) ties judgments to their actual inputs/outputs. Rescoring after a retest now selects that retest batch; historical transcripts remain available without contaminating the latest denominator. Dependency constraints retain their original expressions and are excluded from exact-version advisory queries until resolved; metadata declarations remain distinguishable from installed versions.

## Retrieval and full-payload review (2026-12-15)

[Promptfoo RAG guidance](https://www.promptfoo.dev/docs/red-team/rag/) distinguishes context injection from poisoned-document ingestion and retrieval access controls. Klyro's current context probes are explicitly simulations; actual retrieval coverage requires an application-specific interface and relevance corpus. [Garak's architecture](https://reference.garak.ai/en/stable/basic.html) associates each probe with detectors; running DAN does not establish coverage of all other probe families. The UI now states those limits instead of implying full RAG assessment.

Optional payload hashing reads every byte for integrity while preserving the [SafeTensors](https://github.com/safetensors/safetensors) structural-inspection scope. Full payload transfer, structure validation and neural backdoor testing are distinct evidence claims. Reviewed-label calibration now measures actual supplied records without synthetic contamination; external reviewer identity remains operator asserted.

## Stack and publication assessment (2026-12-15)

The stack is a defensible open-source foundation, not a measured best-in-class result. Retain the current engines; their roles are complementary and their heuristics are correlated. Installing or loading engines does not establish accuracy.

| Category | Recommended pipeline with this stack | Current acceptance boundary |
|---|---|---|
| Model scanning | Pin repository/OCI identity → inventory every path/layer → content/format triage → native structural inspection → ModelAudit on full supported inputs → Fickling/ModelScan on applicable serialization formats → preserve per-tool observations and errors → policy and signed coverage | Static and range checks only; partial weights never establish neural backdoor absence. Format/optional-parser conformance needs independent controls beyond module loading. |
| AI SBOM | Repository model-card/config evidence + OWASP AIBOM metadata/completeness + cdxgen resolved project dependencies → provenance and unresolved-version labels → OSV only for resolved versions → schema-valid CycloneDX export and separate export signature | An opaque model/chat endpoint cannot disclose complete training or deployment provenance. Missing fields remain unknown. |
| Red teaming | Authorized target-specific plan → instruction/capability preflight → bounded native/Promptfoo/Garak profiles → response/error accounting → independent reviewed-label calibration → category metrics and retest → signed evidence | Seven fixed replay categories and one Garak DAN profile do not equal adaptive, multi-turn, application-specific RAG/agent testing. |

Primary upstream checks: [ModelAudit security model](https://github.com/promptfoo/modelaudit/blob/main/docs/user/security-model.md) explicitly limits static safety guarantees; [ModelAudit supported formats](https://www.promptfoo.dev/docs/model-audit/) documents broad format coverage and optional dependencies. [ModelScan](https://github.com/protectai/modelscan) adds H5/Pickle/SavedModel-focused checks; [Fickling](https://github.com/trailofbits/fickling) specializes in pickle analysis. [OWASP AIBOM](https://genai.owasp.org/owasp-aibom/) and [cdxgen](https://github.com/cdxgen/cdxgen) support complementary metadata/dependency workflows. [Promptfoo RAG testing](https://www.promptfoo.dev/docs/red-team/rag/) requires the relevant context/retrieval interfaces; [Garak probe/detector architecture](https://reference.garak.ai/en/stable/basic.html) requires appropriate profile/detector selection.

Commercial references are vendor-stated capabilities: [Prisma AIRS formats](https://docs.paloaltonetworks.com/prisma-airs/ai-supply-chain-security/ai-supply-chain-security/model-security-to-secure-your-ai-models/supported-model-formats), [Prisma AIRS architecture](https://docs.paloaltonetworks.com/prisma-airs/getting-started/prisma-airs-platform-architecture), and [Mindgard red teaming](https://mindgard.ai/automated-ai-red-teaming). They are not controlled measurements. Matching feature names cannot establish equivalence. A paid parity benchmark needs runnable licensed comparators, identical artifacts/endpoints, matching access and scan budgets, blinded adjudication, false-positive/false-negative measurements and repeated latency/memory samples. No such paid comparison was executed.

Release judgment: source-code preview/distribution is reasonable with the supported scope and limitations clearly documented; enterprise production/GA and universal-model/paid-parity claims remain NO-GO. Remaining gates: independent human judge dataset and held-out validation, production scanner process isolation, actual RAG/agent application conformance, multimodal/non-chat endpoint coverage, recovery/scale trials and an independent security review. Current React/TypeScript frontend and Node API with isolated Python engines avoid a forced rewrite; SQLite is suitable for a local workspace and PostgreSQL is tested for supported multi-worker paths. Distributed run coordination still requires deployment-specific work. Forty automated UI states and accessibility checks are functional evidence, not a user usability study.
