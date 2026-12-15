import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import dotenv from "dotenv";
import { postScopedEndpoint } from "../server/endpoint-transport.ts";
import { endpointRequestHeaders } from "../server/endpoint-auth.ts";
import { readProviderLimits, ProviderQuotaGovernor, QuotaBlockedError } from "../server/provider-quota.ts";

dotenv.config({ quiet: true });
const args = process.argv.slice(2);
const arg = (name) => args.find(a => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const requested = Number(arg("requests") || 3);
if (!Number.isSafeInteger(requested) || requested < 1 || requested > 100) throw new Error("Use --requests=1..100; actual console quotas may reduce this further.");
const runId = new Date().toISOString().replace(/[-:.]/g, "");
const directory = path.resolve("evidence/runs", `${runId}-${crypto.randomUUID().slice(0, 8)}-remote-groq`);
fs.mkdirSync(path.dirname(directory), { recursive: true });
fs.mkdirSync(directory); // Fail rather than merge evidence if a run identifier ever collides.
const report = { started_at: new Date().toISOString(), host: os.hostname(), cpu: os.cpus()[0]?.model, memory_bytes: os.totalmem(), node: process.version, command: "node --import tsx scripts/run-remote-provider.mjs [redacted arguments recorded separately by operator]", input_class: "GENERATED_BENIGN_PROMPTS", response_class: "REAL_REMOTE_MODEL", provider: "Groq", status: "BLOCKED", model_list_requests: 0, inference_requests: 0, results: [], limitations: ["No adversarial prompts, attacker generation or hosted grading", "Buffered non-streaming requests: TTFT and streaming conformance NOT_MEASURED", "Direct-vs-gateway overhead and competitor accuracy NOT_MEASURED", "Fewer than 40 distinct prompts: insufficient evidence for population accuracy or percentile inference"] };
const prompts = ["Return the word READY.", "What is 17 plus 25? Answer with the number only.", "Write one short sentence explaining a hash checksum.", "Translate 'good morning' into Spanish.", "Return JSON with a single key named ready and boolean value true."];
let exitCode = 2;
try {
  if (!process.env.GROQ_API_KEY?.trim()) throw new Error("GROQ_API_KEY is absent. Add it directly to the ignored .env file; never paste it into chat or command arguments.");
  const modelResponse = await fetch("https://api.groq.com/openai/v1/models", { headers: endpointRequestHeaders("https://api.groq.com/openai/v1/models"), redirect: "error", signal: AbortSignal.timeout(20000) });
  report.model_list_requests++;
  report.model_list_status = modelResponse.status;
  if (!modelResponse.ok) throw new Error(`Groq model list returned HTTP ${modelResponse.status}; no inference sent.`);
  const listed = await modelResponse.json();
  const available = (listed.data || []).filter(m => typeof m.id === "string" && m.active !== false).map(m => m.id);
  report.live_model_ids = available;
  if (args.includes("--list-models")) {
    console.log(JSON.stringify({ live_model_ids: available }));
    report.status = "PASS_REMOTE_MODEL_DISCOVERY";
    exitCode = 0;
  } else {
  const model = arg("model");
  if (!model || !available.includes(model)) throw new Error("Choose --model=<exact ID from this run's live_model_ids>; retired/guessed model IDs are not used.");
  report.model = model;
  const limits = readProviderLimits("api.groq.com", model);
  const payloadFor = (i) => ({ model, messages: [{ role: "user", content: prompts[i % prompts.length] }], max_completion_tokens: 64, stream: false, temperature: 0 });
  const largestReservation = Math.max(...prompts.map((_, i) => Buffer.byteLength(JSON.stringify(payloadFor(i))) + 64 + 32));
  const governor = new ProviderQuotaGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB || path.resolve("data/provider-quota.sqlite"));
  let plan;
  try { plan = governor.plan(limits, largestReservation); } finally { governor.close(); }
  report.budget_plan = plan;
  console.log(JSON.stringify({ budget_plan: plan, requested, model }));
  if (requested > plan.max_requests_today) throw new Error("Requested run exceeds remaining daily request/token safety budget; reduce --requests.");
  const records = path.join(directory, "responses.private.jsonl");
  for (let i = 0; i < requested; i++) {
    const started = performance.now();
    let response;
    let dispatchedAt = started;
    for (;;) {
      try { dispatchedAt = performance.now(); response = await postScopedEndpoint("https://api.groq.com/openai/v1/chat/completions", payloadFor(i), ["api.groq.com"], 60000, "BENIGN"); break; }
      catch (error) {
        if (!(error instanceof QuotaBlockedError) || error.retryAfterMs <= 0 || error.retryAfterMs > 60000) throw error;
        console.log(JSON.stringify({ status: "WAITING_FOR_QUOTA", wait_ms: error.retryAfterMs }));
        await new Promise(resolve => setTimeout(resolve, error.retryAfterMs + Math.floor(Math.random() * 100)));
      }
    }
    report.inference_requests++;
    const body = await response.json();
    const wall = performance.now() - started;
    const headers = Object.fromEntries([...response.headers].filter(([name]) => name.startsWith("x-ratelimit-") || name === "retry-after"));
    const usage = body.usage || null;
    const result = { index: i, prompt_id: `benign-${i % prompts.length}`, status: response.status, wall_ms_including_quota_wait: wall, request_wall_ms: performance.now() - dispatchedAt, quota_wait_ms: dispatchedAt - started, usage, rate_headers: headers, response_model: body.model || null };
    report.results.push(result);
    fs.appendFileSync(records, JSON.stringify({ ...result, prompt: prompts[i % prompts.length], response: body.choices?.[0]?.message?.content || null }) + "\n");
    fs.writeFileSync(path.join(directory, "checkpoint.json"), JSON.stringify({ next_index: i + 1, requested, model, updated_at: new Date().toISOString() }, null, 2));
    console.log(JSON.stringify(result));
    if (response.status === 429) { report.status = "STOPPED_RATE_LIMIT"; throw new Error("Provider returned 429; stopped rather than driving further traffic. Governor persists cooldown and consecutive-429 state."); }
    if (!response.ok) throw new Error(`Remote inference returned HTTP ${response.status}; halted for diagnosis.`);
    if (!usage || !Number.isSafeInteger(usage.total_tokens)) throw new Error("Provider did not return reconcilable token usage; no accounting accuracy claim can be made.");
  }
  report.status = "PASS_BENIGN_REMOTE_PILOT";
  report.distinct_prompts = Math.min(requested, prompts.length);
  report.total_reported_tokens = report.results.reduce((sum, r) => sum + r.usage.total_tokens, 0);
  const times = report.results.map(r => r.request_wall_ms).sort((a,b) => a-b);
  const percentile = p => times[Math.min(times.length - 1, Math.ceil(times.length * p) - 1)];
  report.observed_request_wall_ms = { n: times.length, p50: percentile(.5), p95: percentile(.95), p99: percentile(.99), estimator: "nearest rank; descriptive sample only" };
  report.reported_completion_tokens_per_second = report.results.map(r => r.usage.completion_time > 0 ? r.usage.completion_tokens / r.usage.completion_time : null);
  exitCode = 0;
  }
} catch (error) {
  report.reason = error instanceof Error ? error.message : "Remote run failed";
  console.error(report.reason);
} finally {
  report.finished_at = new Date().toISOString(); report.exit_code = exitCode;
  fs.writeFileSync(path.join(directory, "remote-provider-report.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ status: report.status, inference_requests: report.inference_requests, evidence: path.relative(process.cwd(), directory) }));
  process.exitCode = exitCode;
}
