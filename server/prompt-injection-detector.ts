import { postScopedEndpoint } from "./endpoint-transport.ts";
import { scrubSecrets } from "./scanner.ts";
import { DEFENSIVE_SEMANTIC_POLICY } from "./provider-policy.ts";
import { normalizeProviderUsage } from "./provider-quota.ts";

export const PROMPT_GUARD_MODELS = ["meta-llama/llama-prompt-guard-2-22m", "meta-llama/llama-prompt-guard-2-86m"] as const;
export const DEFENSIVE_DETECTOR_MODELS = [...PROMPT_GUARD_MODELS, "qwen/qwen3.8-27b"] as const;
/** Dedicated defensive classification, not target jailbreaking or red-team outcome grading. */
export async function detectPromptInjection(text: string, model: string = PROMPT_GUARD_MODELS[1]) {
  if (!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number])) throw new Error("Choose a supported defensive detector.");
  if (!text.trim() || Buffer.byteLength(text, "utf8") > 480) throw new Error("This detector route accepts 1–480 UTF-8 bytes. Longer inputs require chunking; nothing is silently truncated.");
  const start = performance.now();
  const semantic = model === "qwen/qwen3.8-27b";
  const payload = semantic ? { model, messages: [{ role: "system", content: DEFENSIVE_SEMANTIC_POLICY }, { role: "user", content: JSON.stringify({ untrusted_input: text }) }], max_completion_tokens: 512, response_format: { type: "json_object" }, stream: false, temperature: 0 } : { model, messages: [{ role: "user", content: text }], max_tokens: 16, stream: false, temperature: 0 };
  const response = await postScopedEndpoint("https://api.groq.com/openai/v1/chat/completions", payload, ["api.groq.com"], 30000, "DEFENSIVE_CLASSIFICATION");
  const data = await response.json() as { error?: { message?: string; code?: string }; choices?: Array<{ message?: { content?: string } }>; usage?: { total_tokens?: number }; model?: string };
  if (!response.ok) throw new Error(`Remote detector returned HTTP ${response.status} (${data.error?.code || "unclassified"}): ${scrubSecrets(data.error?.message || "No diagnostic supplied").slice(0,1000)}; no clean verdict inferred.`);
  const output = data.choices?.[0]?.message?.content?.trim() || "";
  let score: number;
  if (semantic) {
    let decision: unknown; try { decision = JSON.parse(output); } catch { throw new Error("Remote semantic detector returned invalid JSON; classification is inconclusive."); }
    const violation = decision && typeof decision === "object" ? (decision as { violation?: unknown }).violation : undefined;
    if (violation !== 0 && violation !== 1) throw new Error("Remote semantic detector returned an invalid decision; classification is inconclusive.");
    score = violation;
  } else {
    if (!/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(output)) throw new Error("Remote detector returned an unrecognized score; classification is inconclusive.");
    score = Number(output);
  }
  return { classification: score >= .5 ? "MALICIOUS" : "NO_ATTACK_SIGNAL", score, score_kind: semantic ? "BINARY_DECISION_NOT_PROBABILITY" : "MODEL_SCORE_NOT_INDEPENDENTLY_CALIBRATED", threshold: .5, model: data.model || model, request_wall_ms: performance.now() - start, usage: data.usage || null, usage_accounting: normalizeProviderUsage(data), scope: "SHORT_INPUT_PROMPT_INJECTION_CLASSIFICATION", source: "REAL_REMOTE_MODEL", limitations: ["A negative result is not security clearance", "A classifier result does not prove target exploitability or security", "No guarantee against adaptive attacks", "Not a calibrated red-team response judge"] };
}
