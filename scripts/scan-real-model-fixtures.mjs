import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { executeExternalScanner, fingerprintBuffer, probeExternalTools } from "../server/scanner.ts";
import { inspectByTaxonomy } from "../server/taxonomy.ts";
import { mergeVerdictsV2 } from "../server/verdict.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const models = [
  "data/real-models/tiny-gpt2/pytorch_model.bin",
  "data/real-models/tiny-random-bert/model.safetensors",
];
const toolHealth = await probeExternalTools(root);
let aggregateBytes = 0;
for (const relative of models) {
  const file = path.join(root, relative);
  const bytes = fs.readFileSync(file);
  aggregateBytes += bytes.length;
  if (bytes.length > 100 * 1024 * 1024 || aggregateBytes > 1024 * 1024 * 1024) {
    throw new Error(`Real-model test budget exceeded: file=${bytes.length} bytes, aggregate=${aggregateBytes} bytes.`);
  }
  const hash = crypto.createHash("sha256").update(bytes).digest("hex");
  const fp = fingerprintBuffer(path.basename(file), bytes);
  const native = inspectByTaxonomy(path.basename(file), bytes);
  const tools = [];
  for (const name of ["modelscan", "fickling", "modelaudit"]) {
    const result = await executeExternalScanner(name, toolHealth.find((t) => t.tool === name), bytes, path.basename(file), hash);
    tools.push({ tool: name, verdict: result.verdict, findings: result.findings.map(({ title, severity, evidence }) => ({ title, severity, evidence })) });
  }
  const nativeVerdict = {
    tool: "warden-native-static",
    tool_version: "0.1.0",
    outcome: native.verdict,
    finding_count: native.findings.length,
    duration_ms: 0,
    command_hash: hash,
    diagnostic: "static inspection over exact local model bytes",
    evidence: native.findings.flatMap((finding) => finding.evidence),
  };
  const consensus = mergeVerdictsV2([nativeVerdict, ...tools.map((tool) => tool.verdict)]);
  const requiredTools = fp.format === "pickle" ? ["modelscan", "fickling", "modelaudit"] : ["modelaudit"];
  const missingOrFailed = tools.filter(({ verdict }) => requiredTools.includes(verdict.tool) &&
    ["tool_unavailable", "error", "unknown"].includes(verdict.outcome));
  if (missingOrFailed.length) {
    throw new Error(`Required real scanner failed for ${relative}: ${missingOrFailed.map(({ verdict }) => `${verdict.tool}=${verdict.outcome}`).join(", ")}`);
  }
  console.log(JSON.stringify({
    evidence_class: "REAL_TOOL",
    input_evidence_class: "REAL_MODEL",
    path: relative,
    sha256: hash,
    size_bytes: bytes.length,
    aggregate_real_model_bytes: aggregateBytes,
    format: fp.format,
    native: { verdict: native.verdict, support_tier: native.support_tier, findings: native.findings.map(({ title, severity, evidence }) => ({ title, severity, evidence })) },
    tools,
    consensus,
  }));
}
