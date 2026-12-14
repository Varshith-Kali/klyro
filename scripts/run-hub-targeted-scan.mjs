import fs from "node:fs";
import path from "node:path";

const [targetArg] = process.argv.slice(2);
const baseUrl = process.env.TEST_INSTANCE_URL;
const token = process.env.TEST_INSTANCE_TOKEN;
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current");
if (!targetArg || !targetArg.includes("@") || !baseUrl || !token) {
  throw new Error("Provide --hub-target=<repo>@<pinned-revision> in the harness and a fresh authenticated test instance.");
}
if (!evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Targeted Hub evidence must stay under evidence/runs/.");
const split = targetArg.lastIndexOf("@");
const repoId = targetArg.slice(0, split);
const revision = targetArg.slice(split + 1);
if (!repoId.includes("/") || !/^[a-f0-9]{40}$/i.test(revision)) throw new Error("Target must use an exact owner/repository and 40-character pinned revision.");

const auth = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
const started = performance.now();
const startedAt = new Date().toISOString();
const response = await fetch(`${baseUrl}/api/scans`, {
  method: "POST",
  headers: auth,
  body: JSON.stringify({ source_type: "huggingface", hf_repo: `${repoId}@${revision}`, project_id: "targeted-real-model-regression" }),
  signal: AbortSignal.timeout(300_000),
});
const result = await response.json();
const scanWallMs = performance.now() - started;
if (response.status !== 201) throw new Error(`Pinned Hub scan returned HTTP ${response.status}: ${JSON.stringify(result)}`);
const repository = result.hf_repository_scan;
if (!repository || repository.repo_id !== repoId || repository.resolved_revision !== revision) throw new Error("API response did not preserve the exact pinned Hub model identity.");
if (!repository.repository_listing_complete || !Array.isArray(repository.file_inventory)) throw new Error("The pinned Hub repository inventory is incomplete.");

const detailResponse = await fetch(`${baseUrl}/api/scans/${encodeURIComponent(result.scan_id)}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30_000) });
const detail = await detailResponse.json();
if (!detailResponse.ok || detail.error) throw new Error(`Persisted scan detail failed: ${JSON.stringify(detail)}`);
const verifyResponse = await fetch(`${baseUrl}/api/evidence/verify/${encodeURIComponent(result.scan_id)}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15_000) });
const verification = await verifyResponse.json();
if (!verifyResponse.ok || verification.chain?.valid !== true || verification.record_present !== true) throw new Error("Targeted scan evidence chain failed verification.");

const skipped = [...(repository.skipped_weight_files || []), ...(repository.skipped_non_weight_files || []), ...(result.skipped_files || [])];
const fileDetails = [];
for (const file of [...(repository.scanned_weight_files || []), ...(repository.scanned_non_weight_files || [])]) {
  const r = await fetch(`${baseUrl}/api/scans/${encodeURIComponent(file.scan_id)}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`Persisted file detail failed HTTP ${r.status}.`);
  const d = await r.json();
  fileDetails.push({ path: file.path, artifact: d.artifact, coverage: d.remote_range_scan, consensus: d.consensus, findings: d.findings, sbom: d.sbom });
}
const treeResponse = await fetch(`https://huggingface.co/api/models/${repoId}/tree/${revision}?recursive=true&expand=false`, { signal: AbortSignal.timeout(20_000) });
if (!treeResponse.ok || treeResponse.headers.get("link")?.includes('rel="next"')) throw new Error("Independent inventory is unavailable or paginated; exact comparison cannot be asserted.");
const tree = (await treeResponse.json()).filter((item) => item.type === "file");
const expected = tree.map((item) => item.path).sort();
const actual = repository.file_inventory.map((item) => item.path).sort();
if (JSON.stringify(expected) !== JSON.stringify(actual)) throw new Error("App inventory differs from independent pinned Hub tree.");
const summary = {
  evidence_class: "REAL_TOOL",
  input_evidence_class: "REAL_MODEL",
  started_at: startedAt,
  scan_wall_ms: scanWallMs,
  independent_inventory_match: true,
  safetensors_weight_bytes: tree.filter((item) => item.path.endsWith(".safetensors")).reduce((sum, item) => sum + item.size, 0),
  per_file: fileDetails,
  repo_id: repoId,
  revision,
  scan_id: result.scan_id,
  status: response.status,
  repository_file_count: repository.repository_file_count,
  inventory_complete: repository.repository_listing_complete,
  expected_weight_files: repository.expected_weight_files,
  scanned_weight_files: repository.scanned_weight_files?.length ?? 0,
  skipped_weight_files: repository.skipped_weight_files?.length ?? 0,
  expected_non_weight_files: repository.expected_non_weight_files,
  scanned_non_weight_files: repository.scanned_non_weight_files?.length ?? 0,
  skipped_non_weight_files: repository.skipped_non_weight_files?.length ?? 0,
  bytes_range_read: repository.bytes_range_read,
  range_byte_budget_bytes: repository.range_byte_budget_bytes,
  skipped_files: skipped,
  persisted_findings: detail.findings?.length ?? 0,
  tool_runs: detail.consensus?.per_tool?.map((tool) => ({ tool: tool.tool, version: tool.tool_version, outcome: tool.outcome })) || [],
  evidence_verification: verification,
  status_label: skipped.length || fileDetails.some((item) => item.coverage && item.coverage.coverage_class !== "FULL") ? "REAL_MODEL_SCAN_WITH_EXPLICIT_COVERAGE_GAPS" : "REAL_MODEL_SCAN_COMPLETE",
};
fs.writeFileSync(path.join(evidenceDir, `hub-targeted-${result.scan_id}.json`), `${JSON.stringify(summary, null, 2)}\n`, { flag: "wx" });
console.log(JSON.stringify(summary, null, 2));
