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
