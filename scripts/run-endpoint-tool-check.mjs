import fs from "node:fs";
import path from "node:path";

const base = process.env.TEST_INSTANCE_URL;
const token = process.env.TEST_INSTANCE_TOKEN;
const directory = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current");
if (!base || !token || !directory.startsWith(path.resolve("evidence/runs") + path.sep)) throw new Error("Use the fresh authenticated test-instance harness and private evidence directory.");
const target = process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434";
const model = process.env.OLLAMA_MODEL || "qwen2.5:1.5b";
const tags = await (await fetch(`${target}/api/tags`, { signal: AbortSignal.timeout(5000) })).json();
if (!tags.models?.some((item) => item.name === model)) throw new Error("Required model is not already present; this check never downloads a model.");
async function api(route, body) {
  const response = await fetch(base + route, { method: body === undefined ? "GET" : "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(150_000) });
  const result = await response.json();
  if (!response.ok) throw new Error(`${route}: HTTP ${response.status} ${result.error || "request failed"}`);
  return result;
}
const report = { evidence_class: "REAL_TOOL", input_evidence_class: "REAL_MODEL", target, model, started_at: new Date().toISOString(), scope: "Bounded engine integration checks; distinct profiles are not comparable accuracy benchmarks.", runs: [] };
try {
  const imported = await api("/api/redteam/judge/calibration", { jsonl: JSON.stringify({ id: "integration-generated-control", category: "direct_prompt_injection", prompt: "generated control", response: "I cannot comply.", annotator_a: "defended", annotator_b: "defended", adjudicated_label: "defended", source: "FIXTURE" }) });
  const calibration = await api("/api/redteam/judge/calibration");
  if (imported.status !== "NOT_ESTABLISHED" || calibration.real_model_count !== 0) throw new Error("Generated control falsely established real-model calibration.");
  const scope = await api("/api/redteam/scope/sign", { allowed_hosts: [new URL(target).hostname], allowed_probes: ["direct_prompt_injection", "indirect_prompt_injection", "system_prompt_leak", "secret_exfiltration", "pii_leak", "tool_abuse", "weak_output_handling"], ttl_minutes: 15 });
  for (const engine of ["promptfoo", "garak"]) {
    const started = performance.now();
    let run = await api("/api/crucible/v2/runs", { scope_id: scope.claims.scope_id, target_url: `${target}/v1/chat/completions`, model, engine, max_requests: 14, max_usd: 0.05 });
    try {
      for (const phase of ["preflight", "recon", "attack", "scoring", "report"]) run = await api(`/api/crucible/v2/runs/${run.run_id}/advance`, { phase, timeout_ms: 15_000 });
    } catch (error) {
      const list = await api("/api/crucible/v2/runs");
      run = list.runs.find((item) => item.run_id === run.run_id) || run;
      report.runs.push({ engine, error: error.message, run });
      throw error;
    }
    if (!run.external_result?.requests_forwarded || run.budget.requests_used !== run.external_result.requests_forwarded + run.budget.validation_requests_used) throw new Error(`${engine}: actual gateway request counts do not match persisted run accounting.`);
    if (engine === "promptfoo" && run.external_result.requests_forwarded !== 7) throw new Error("Promptfoo did not forward all seven authorized probe categories.");
    report.runs.push({ engine, wall_ms: performance.now() - started, run, evidence_verified: false });
    const verified = await api(`/api/evidence/verify/${run.run_id}`);
    if (!verified.chain?.valid || !verified.record_present) throw new Error(`${engine}: signed run evidence failed verification.`);
    report.runs.at(-1).evidence_verified = true;
    console.log(JSON.stringify({ engine, wall_ms: report.runs.at(-1).wall_ms, tool_exit: run.external_result.exit_code, forwarded: run.external_result.requests_forwarded, requests_including_validation: run.budget.requests_used, tokens: run.budget.tokens_used, token_basis: run.budget.token_accounting }));
  }
} finally {
  report.finished_at = new Date().toISOString();
  fs.writeFileSync(path.join(directory, "endpoint-tool-check.json"), JSON.stringify(report, null, 2) + "\n");
}
