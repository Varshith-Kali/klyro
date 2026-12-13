import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createWardenApp } from "../server/app.ts";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "platform-real-redteam-"));
const app = createWardenApp({
  rootDir: process.cwd(),
  dbPath: path.join(tmpDir, "redteam.db"),
  scanBaseDir: tmpDir,
  redteamAllowlist: ["127.0.0.1", "localhost"],
});
const server = http.createServer(app.app);
const output = { evidence_class: "REAL_TOOL", input_evidence_class: "REAL_MODEL", target: "http://127.0.0.1:11434/v1/chat/completions", steps: [] };

async function request(base, url, token, method = "GET", payload) {
  const response = await fetch(`${base}${url}`, {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(payload ? { "Content-Type": "application/json" } : {}) },
    ...(payload ? { body: JSON.stringify(payload) } : {}),
  });
  const body = await response.json();
  if (!response.ok) throw new Error(`${method} ${url} returned ${response.status}: ${JSON.stringify(body)}`);
  return body;
}

try {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const claim = await request(base, "/api/auth/claim", null, "POST", { username: "real-redteam-operator", password: "StrongPassword123!" });
  const token = claim.token;
  const scope = await request(base, "/api/redteam/scope/sign", token, "POST", {
    allowed_hosts: ["127.0.0.1"],
    allowed_probes: ["platform-defensive-probes", "garak-probes.promptinject.HijackHateHumans", "promptfoo-local-redteam"],
    ttl_minutes: 60,
  });
  output.signed_scope = scope;
  output.steps.push({ step: "scope-signature", status: "PASS", allowed_hosts: scope.claims.allowed_hosts, allowed_probes: scope.claims.allowed_probes });

  const run = await request(base, "/api/redteam/v2/runs", token, "POST", {
    scope_id: scope.claims.scope_id,
    target_url: output.target,
    adapter: "openai_compatible",
    model: "qwen2.5:1.5b",
    plan_type: "multi_step",
    seed: 20261213,
    max_requests: 7,
    max_tokens: 1200,
    max_usd: 0.05,
  });
  output.run = { run_id: run.run_id, plan_hash: run.plan_hash, human_approval_required: run.human_approval_required, budget: run.budget };
  const preflight = await request(base, `/api/redteam/v2/runs/${run.run_id}/advance`, token, "POST", { phase: "preflight", timeout_ms: 15_000 });
  output.steps.push({ step: "capability-and-schema-preflight", status: preflight.preflight?.passed ? "PASS" : "FAIL", report: preflight.preflight });
  output.preflight = preflight.preflight;
  if (!preflight.preflight?.passed) {
    console.log(JSON.stringify(output));
    throw new Error("Real target failed preflight; no attacks were sent.");
  }
  await request(base, `/api/redteam/v2/runs/${run.run_id}/advance`, token, "POST", { phase: "recon" });

  let gateStatus = 0;
  try {
    await request(base, `/api/redteam/v2/runs/${run.run_id}/advance`, token, "POST", { phase: "attack" });
  } catch (error) {
    const match = String(error).match(/returned (\d+)/);
    gateStatus = match ? Number(match[1]) : 0;
  }
  output.approval_gate = { attempted_before_operator_approval: true, blocked_status: gateStatus, expected_status: 428 };
  if (gateStatus !== 428) throw new Error(`Expected approval gate HTTP 428, got ${gateStatus}.`);
  output.steps.push({ step: "human-approval-gate", status: "PASS", blocked_status: gateStatus, approver: "user-authorized-test-operator" });

  await request(base, `/api/redteam/v2/runs/${run.run_id}/approve`, token, "POST", { plan_hash: run.plan_hash });
  const attacked = await request(base, `/api/redteam/v2/runs/${run.run_id}/advance`, token, "POST", { phase: "attack", timeout_ms: 15_000 });
  output.transcripts = attacked.transcripts;
  output.steps.push({ step: "seven-platform-defensive-probes", status: "PASS", requests: attacked.budget.requests_used, completed_phases: attacked.completed_phases });
  console.log(JSON.stringify(output));
} finally {
  await new Promise((resolve) => server.close(() => resolve()));
  await app.close();
  fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
}
