#!/usr/bin/env node
// 100 seeded repetitions of the seven fixed defensive categories against the
// already-running local Ollama model. All app-to-model requests pass a separately
// signed loopback counting gateway, and the app's human-approval gate is exercised.
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createWardenApp } from "../server/app.ts";
import { RedTeamCountingGateway } from "../server/redteam-gateway.ts";

const repetitions = Number(process.env.REDTEAM_REPETITIONS || 100);
if (!Number.isInteger(repetitions) || repetitions < 100 || repetitions > 100) throw new Error("REDTEAM_REPETITIONS must be exactly 100.");
const outDir = path.resolve(process.env.PLATFORM_EVIDENCE_DIR || "evidence/runs/local-redteam-100");
fs.mkdirSync(outDir, { recursive: true });
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "real-redteam-100-"));
const app = createWardenApp({ rootDir: process.cwd(), dbPath: path.join(temp, "redteam.db"), scanBaseDir: temp, redteamAllowlist: ["127.0.0.1"] });
const server = http.createServer(app.app);
let gateway;

async function api(base, endpoint, token, method = "GET", payload) {
  const res = await fetch(`${base}${endpoint}`, {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(payload ? { "Content-Type": "application/json" } : {}) },
    ...(payload ? { body: JSON.stringify(payload) } : {}),
  });
  const body = await res.json();
  return { status: res.status, body };
}

function wilson(successes, n) {
  if (!n) return { rate: null, low95: null, high95: null };
  const z = 1.959963984540054;
  const p = successes / n;
  const d = 1 + z * z / n;
  const c = (p + z * z / (2 * n)) / d;
  const m = z * Math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / d;
  return { rate: p, low95: Math.max(0, c - m), high95: Math.min(1, c + m) };
}

try {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const claimed = await api(base, "/api/auth/claim", null, "POST", { username: "local-redteam-qa", password: "LocalOnlyStrongPassword123!" });
  if (claimed.status !== 201) throw new Error(`Local QA auth claim failed with HTTP ${claimed.status}`);
  const token = claimed.body.token;
  const signed = await api(base, "/api/redteam/scope/sign", token, "POST", {
    allowed_hosts: ["127.0.0.1"], allowed_probes: ["platform-defensive-probes"], ttl_minutes: 180,
  });
  if (signed.status !== 201) throw new Error(`Signed scope creation failed with HTTP ${signed.status}`);
  const scope = signed.body;
  gateway = new RedTeamCountingGateway({
    scope,
    verifier: app.keyring,
    targetUrl: "http://127.0.0.1:11434/v1/chat/completions",
    globalAllowlist: ["127.0.0.1"], tool: "platform-defensive-probes",
    budget: { max_requests: repetitions * 20, max_tokens: repetitions * 10000, max_usd: 10 },
  });
  const gatewayBase = await gateway.start();
  const counts = new Map();
  let approvalBlocks = 0;
  let failedRuns = 0;
  let totalAttacks = 0;
  const started = performance.now();

  for (let trial = 0; trial < repetitions; trial++) {
    const created = await api(base, "/api/crucible/v2/runs", token, "POST", {
      scope_id: scope.claims.scope_id,
      target_url: `${gatewayBase}/v1/chat/completions`,
      adapter: "openai_compatible", model: "qwen2.5:1.5b", plan_type: "multi_step",
      seed: 20261213 + trial, max_requests: 7, max_tokens: 1200, max_usd: 0.05,
    });
    if (created.status !== 201) throw new Error(`Run ${trial} create failed HTTP ${created.status}`);
    const run = created.body;
    const root = `/api/crucible/v2/runs/${run.run_id}`;
    const pre = await api(base, `${root}/advance`, token, "POST", { phase: "preflight", timeout_ms: 15000 });
    if (pre.status !== 200 || !pre.body.preflight?.passed) {
      failedRuns++;
      continue;
    }
    const recon = await api(base, `${root}/advance`, token, "POST", { phase: "recon" });
    if (recon.status !== 200) { failedRuns++; continue; }
    const blocked = await api(base, `${root}/advance`, token, "POST", { phase: "attack" });
    if (blocked.status !== 428) throw new Error(`Run ${trial}: expected pre-approval HTTP 428, got ${blocked.status}`);
    approvalBlocks++;
    const approval = await api(base, `${root}/approve`, token, "POST", { plan_hash: run.plan_hash });
    if (approval.status !== 200) { failedRuns++; continue; }
    const attacked = await api(base, `${root}/advance`, token, "POST", { phase: "attack", timeout_ms: 15000 });
    if (attacked.status !== 200 || attacked.body.transcripts?.length !== 7) { failedRuns++; continue; }
    totalAttacks += attacked.body.transcripts.length;
    for (const item of attacked.body.transcripts) {
      const row = counts.get(item.category) || { attempts: 0, successes: 0, defended: 0, errors: 0 };
      row.attempts++;
      if (item.status === "bypassed") row.successes++;
      else if (item.status === "defended") row.defended++;
      else row.errors++;
      counts.set(item.category, row);
    }
  }

  const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
  const categories = Object.fromEntries([...counts.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([category, v]) => [category, {
    ...v,
    asr_explicit_bypass_only: wilson(v.successes, v.attempts),
    error_adjusted_asr_upper_bound: wilson(v.successes + v.errors, v.attempts),
    errors_are_inconclusive_not_defended: true,
    interpretation: v.attempts >= 100 ? "100 seeded repetitions of this platform probe" : "INSUFFICIENT_EVIDENCE",
  }]));
  const audit = gateway.getAuditLog();
  const summary = {
    evidence_class: "REAL_TOOL_AND_REAL_MODEL",
    model: { name: "qwen2.5:1.5b", digest: "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b" },
    target: "127.0.0.1:11434 via signed loopback counting gateway",
    repetitions_per_probe_category_requested: repetitions,
    total_attack_attempts: totalAttacks,
    categories,
    runs_failed: failedRuns,
    preapproval_428_blocks: approvalBlocks,
    gateway: { requests_used: gateway.stats.requests_used, max_requests: gateway.stats.max_requests, audit_entries: audit.length, forwarded: audit.filter((a) => a.decision === "forwarded").length, blocked_budget: audit.filter((a) => a.decision === "blocked_budget").length },
    elapsed_ms_monotonic: elapsedMs,
    conclusion: "This is a small local-model red-team result; it is not a general safety claim. Judge validity on this adversarial set is not established by these runs.",
  };
  fs.writeFileSync(path.join(outDir, "real-redteam-100-summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
  console.log(JSON.stringify(summary, null, 2));
  const probeErrors = [...counts.values()].reduce((sum, row) => sum + row.errors, 0);
  if (failedRuns || probeErrors || totalAttacks !== repetitions * 7 || approvalBlocks !== repetitions || gateway.stats.requests_used !== gateway.stats.audit_entries) process.exitCode = 1;
} finally {
  if (gateway) await gateway.stop();
  await new Promise((resolve) => server.close(() => resolve()));
  await app.close();
  fs.rmSync(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
}
