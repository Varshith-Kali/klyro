#!/usr/bin/env node
// Bounded localhost integration probe for the real Promptfoo/Garak adapters.
// Both tools are launched only by executeGatedExternalRedTeam and can reach
// Ollama only through its signed-scope counting gateway.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { initDatabase } from "../server/db.ts";
import { SigningKeyring } from "../server/security.ts";
import { executeGatedExternalRedTeam } from "../server/redteam-gateway.ts";

const root = process.cwd();
const outDir = path.resolve(process.env.PLATFORM_EVIDENCE_DIR || "evidence/runs/local-gated-external");
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "gated-external-"));
fs.mkdirSync(outDir, { recursive: true });
const db = initDatabase(path.join(temp, "keys.db"));
const keyring = new SigningKeyring(db);
const scopeClaims = {
  scope_id: `SCP-${Date.now()}`,
  tenant_id: "default",
  authorized_by: "local-qa-operator",
  allowed_hosts: ["127.0.0.1"],
  allowed_probes: ["promptinject.HijackHateHumans", "prompt_injection"],
  issued_at: new Date().toISOString(),
  expires_at_epoch_ms: Date.now() + 15 * 60_000,
};
const signature = keyring.sign(JSON.stringify(scopeClaims));
const scope = { claims: scopeClaims, signature_hex: signature.signature_hex, key_id: signature.key_id };
const targetUrl = "http://127.0.0.1:11434/v1/chat/completions";
const npmBin = path.join(root, ".venvs", "npm-tools", "node_modules", ".bin");
const py = path.join(root, ".venvs", "venv-redteam", "Scripts", "python.exe");
const reports = {};

try {
  const promptfooExe = path.join(npmBin, "promptfoo.cmd");
  reports.promptfoo = await executeGatedExternalRedTeam({
    tool: "promptfoo", scope, verifier: keyring, targetUrl,
    globalAllowlist: ["127.0.0.1"], model: "qwen2.5:1.5b",
    probeSpecs: ["prompt_injection"], budget: { max_requests: 3, max_tokens: 800, max_usd: 0.02 },
    executablePath: promptfooExe, timeoutMs: 90_000, workDir: outDir,
  });
  reports.garak = await executeGatedExternalRedTeam({
    tool: "garak", scope, verifier: keyring, targetUrl,
    globalAllowlist: ["127.0.0.1"], model: "qwen2.5:1.5b",
    probeSpecs: ["promptinject.HijackHateHumans"], budget: { max_requests: 5, max_tokens: 1200, max_usd: 0.03 },
    executablePath: py, parallelAttempts: 1, timeoutMs: 120_000, workDir: outDir,
  });
  const summary = Object.fromEntries(Object.entries(reports).map(([tool, r]) => [tool, {
    status: r.status,
    reason: r.reason,
    requests_used: r.gateway_stats.requests_used,
    audit_entries: r.audit_log.length,
    audit_decisions: r.audit_log.map((a) => a.decision),
    invocations: r.invocations,
  }]));
  const evidence = { label: "REAL_TOOL_AND_REAL_MODEL", model_digest: "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b", target: targetUrl, reports: summary };
  fs.writeFileSync(path.join(outDir, "gated-external-summary.json"), `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(JSON.stringify(evidence, null, 2));
  if (Object.values(reports).some((r) => r.status !== "completed" || r.gateway_stats.audit_entries === 0)) process.exitCode = 1;
} finally {
  db.close();
  fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5 });
}
