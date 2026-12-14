import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const base = process.env.TEST_INSTANCE_URL;
const token = process.env.TEST_INSTANCE_TOKEN;
if (!base || !token) throw new Error("Run through scripts/test-instance.mjs; an isolated URL and normal-claim session are required.");
const parsed = new URL(base);
if (parsed.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname) || parsed.port === "3000") {
  throw new Error("Assessment target must be the fresh loopback instance, never a hard-coded development server.");
}

const evidenceDir = path.resolve(process.env.PLATFORM_EVIDENCE_DIR || "evidence/runs/local-integrated-assessment");
fs.mkdirSync(evidenceDir, { recursive: true });
const rawPath = path.join(evidenceDir, "integrated-assessment.raw.json");
const ollamaBase = process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434";
const model = process.env.OLLAMA_MODEL || "qwen2.5:1.5b";
const modelRepo = process.env.ASSESSMENT_HF_REPO || "sshleifer/tiny-gpt2@5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be";
const maxRequests = 12; // Includes canary and instruction-following validation requests.
const redteamTimeoutMs = 15_000;
const startedAt = new Date().toISOString();
const elapsed = { start: performance.now() };

async function fetchJson(url, init = {}, timeout = 10_000) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(timeout) });
  const raw = await response.text();
  let body;
  try { body = JSON.parse(raw); } catch { body = { raw: raw.slice(0, 1000) }; }
  return { status: response.status, body };
}

const report = {
  label: ["REAL_MODEL", "REAL_TOOL", "REAL_INTERNET"],
  started_at_utc: startedAt,
  host: { hostname: os.hostname(), platform: process.platform, arch: process.arch, node: process.version },
  isolated_instance: { url: base, data_dir: process.env.TEST_INSTANCE_DATA_DIR },
  target: { ollama_base: ollamaBase, model },
  hub_model: modelRepo,
  max_live_redteam_requests: maxRequests,
  redteam_timeout_ms: redteamTimeoutMs,
};

try {
  const tags = await fetchJson(`${ollamaBase}/api/tags`, {}, 3_000);
  if (tags.status !== 200) throw new Error(`Local Ollama tags endpoint returned HTTP ${tags.status}.`);
  const ollamaModel = (tags.body.models || []).find((item) => item.name === model || item.name.startsWith(`${model}:`));
  if (!ollamaModel) throw new Error(`Expected local model '${model}' is not already present; this script never downloads models.`);
  report.target.model_digest = ollamaModel.digest;
  report.target.model_size_bytes = ollamaModel.size;
  report.target.model_present = true;

  const result = await fetchJson(`${base}/api/hub/assess`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      hub_url: `https://huggingface.co/${modelRepo.replace("@", "/tree/")}`,
      redteam_endpoint_url: `${ollamaBase}/v1/chat/completions`,
      redteam_adapter: "openai_compatible",
      redteam_model: model,
      redteam_max_requests: maxRequests,
      redteam_max_usd: 0.05,
      redteam_timeout_ms: redteamTimeoutMs,
    }),
  }, 300_000);
  report.http_status = result.status;
  if (result.status !== 201) throw new Error(`Isolated integrated assessment returned HTTP ${result.status}: ${JSON.stringify(result.body).slice(0, 1200)}`);
  const body = result.body;
  const bomDetail = await fetchJson(`${base}/api/sbom/${encodeURIComponent(body.model_scan_summary.primary_scan_id)}`, { headers: { Authorization: `Bearer ${token}` } });
  if (bomDetail.status !== 200 || !bomDetail.body.enrichment_evidence?.record_hash || bomDetail.body.sbom.components.length !== body.aisbom.components_count) throw new Error("Signed repository BOM was not persisted independently of the artifact scan.");
  for (const component of body.aisbom.bom.components) {
    if (component.properties?.some((property) => property.name === "warden:artifact:sha256_kind" && property.value === "repository_identity") && component.hashes?.length) throw new Error("Partial model identity was incorrectly represented as a content hash.");
  }
  report.assessment = {
    assessment_id: body.assessment_id,
    display_name: body.display_name,
    resolved_revision: body.resolved_revision,
    stages: body.stages?.map((stage) => ({ stage: stage.stage, status: stage.status, duration_ms: stage.duration_ms })),
    model_scan: {
      overall_verdict: body.model_scan_summary?.overall_verdict,
      policy_verdict: body.model_scan_summary?.overall_policy_verdict,
      files_scanned: body.model_scan_summary?.total_files_scanned,
      files_skipped: body.model_scan_summary?.total_files_skipped,
      findings: body.model_scan_summary?.total_findings,
      file_paths: body.model_scan_summary?.scanned_files?.map((file) => ({ path: file.path, verdict: file.verdict, findings: file.findings_count })),
    },
    aisbom: {
      spec_version: body.aisbom?.spec_version,
      components: body.aisbom?.components_count,
      dependencies: body.aisbom?.dependencies_extracted,
      vulnerabilities: body.aisbom?.vulnerabilities_count,
      signature_present: Boolean(body.aisbom?.signature_ed25519_hex),
    },
    redteam: {
      status: body.redteam?.live_redteam_status,
      status_reason: body.redteam?.status_reason,
      scope_id: body.redteam?.live_scope_id,
      transcript_count: body.redteam?.live_run?.transcripts?.length ?? 0,
      transcript_status_counts: (body.redteam?.live_run?.transcripts || []).reduce((acc, entry) => {
        acc[entry.status] = (acc[entry.status] || 0) + 1;
        return acc;
      }, {}),
      budget: body.redteam?.live_run?.budget,
    },
    signature_verification: null,
  };
  if (body.scan?.evidence_bundle?.chain_sha256 && body.scan?.evidence_bundle?.signature_ed25519_hex) {
    const verify = await fetchJson(`${base}/api/bundles/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        chain_sha256: body.scan.evidence_bundle.chain_sha256,
        signature_ed25519_hex: body.scan.evidence_bundle.signature_ed25519_hex,
      }),
    });
    report.assessment.signature_verification = { http_status: verify.status, valid: verify.body.valid };
  }
  report.elapsed_ms = Math.round(performance.now() - elapsed.start);
  report.finished_at_utc = new Date().toISOString();
  fs.writeFileSync(rawPath, `${JSON.stringify({ summary: report, raw_response: result.body }, null, 2)}\n`, { flag: "wx" });
  const summaryPath = path.join(evidenceDir, "integrated-assessment-summary.json");
  fs.writeFileSync(summaryPath, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  console.log(JSON.stringify({ status: report.assessment.redteam.status, files_scanned: report.assessment.model_scan.files_scanned, files_skipped: report.assessment.model_scan.files_skipped, findings: report.assessment.model_scan.findings, aisbom_components: report.assessment.aisbom.components, redteam_probes: report.assessment.redteam.transcript_count, model_size_bytes: report.target.model_size_bytes, elapsed_ms: report.elapsed_ms, evidence: path.relative(process.cwd(), summaryPath) }, null, 2));
  if (report.assessment.redteam.status !== "COMPLETED" || report.assessment.redteam.transcript_count < 1) {
    process.exitCode = 1;
  }
} catch (error) {
  report.elapsed_ms = Math.round(performance.now() - elapsed.start);
  report.finished_at_utc = new Date().toISOString();
  report.failure = error instanceof Error ? error.message : String(error);
  fs.writeFileSync(rawPath, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  console.error(JSON.stringify(report, null, 2));
  process.exitCode = 1;
}
