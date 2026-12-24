# Guardrails integration qualification plan

This run is limited to provider admission and Guardrails state integrity. No inference, paid fallback, adaptive replay, or target-side action is part of CI. Hosted staging conformance requires an existing authorized staging connection. The repository currently has no configured staging environment, endpoint variable, or Actions secrets.

## Admission and fixed gates

The budget for this run is **zero provider inference requests** and zero provider tokens. CI checks admission without dispatch and exercises deterministic state transitions. The propagation target is at most 5 seconds in hosted staging, with zero mismatches between the evaluated policy and its recorded hash. No staging propagation claim can be made from unit tests. The underlying detector, gates, holdout labels, and historical evidence stay fixed. Enforcement remains gated.

| Provider | Benign lane | Adversarial lane |
|---|---|---|
| OpenRouter | Authorized account and model conformance pending staging | Blocked. Prior written approval required |
| Groq | Benign connectivity or approved defensive classification pending staging | Blocked. AUP restrictions apply |
| Cloudflare Workers AI | Benign connection and per-model terms review pending staging | Blocked. Provider and selected model requirements are unverified |

Adversarial families across protected-prompt chat, RAG, tool agents, and multi-turn configurations inherit the provider-wide blocked status. No models have been admitted for such a run. Signed host scope and credentials establish access only. Klyro's Groq intended use is ordinary opt-in connectivity and bounded defensive classification with the documented classifier contract. [OpenRouter terms](https://openrouter.ai/terms) [Groq AUP](https://console.groq.com/docs/legal/ai-policy) [Cloudflare Developer Platform terms](https://www.cloudflare.com/service-specific-terms-developer-platform/)

The CI unit checks cover admitting no managed-provider adversarial request, halting admissions after HTTP access denials, using matching signed snapshot hashes, preserving the in-flight snapshot on a toggle, and preventing offline validation from making candidates Ready. This evidence does not establish a remote outcome, measured rate-control limit, or production readiness.
