import fs from "node:fs";
import path from "node:path";

const baseUrl = process.env.TEST_INSTANCE_URL;
const token = process.env.TEST_INSTANCE_TOKEN;
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current");
if (!baseUrl || !token) throw new Error("Hub smoke requires fresh test-instance URL and admin token.");
if (!evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Hub smoke evidence must stay under evidence/runs/.");

const repoId = "sshleifer/tiny-gpt2";
const revision = "5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be";
const startedAt = new Date().toISOString();
const response = await fetch(`${baseUrl}/api/scans`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  body: JSON.stringify({ source_type: "huggingface", hf_repo: `${repoId}@${revision}`, project_id: "stage-a-range-smoke" }),
  signal: AbortSignal.timeout(180_000),
});
const result = await response.json();
if (response.status !== 201) throw new Error(`Pinned Hub scan returned HTTP ${response.status}: ${JSON.stringify(result)}`);
const repository = result.hf_repository_scan;
if (!repository || repository.repo_id !== repoId || repository.resolved_revision !== revision) {
  throw new Error("Hub scan response did not preserve the pinned repository identity and revision.");
}
if (!Number.isSafeInteger(repository.bytes_range_read) || repository.bytes_range_read <= 0 || repository.bytes_range_read > 50 * 1024 * 1024) {
  throw new Error(`Hub scan violated the cumulative repository range-read budget: ${repository.bytes_range_read}`);
}
if (!repository.repository_listing_complete || repository.repository_file_count < 1) {
  throw new Error("Hub scan did not return a complete independent repository inventory.");
}

const selectedExpected = Number(repository.expected_weight_files || 0) + Number(repository.expected_non_weight_files || 0);
const selectedScanned = (repository.scanned_weight_files || []).length + (repository.scanned_non_weight_files || []).length;
const selectedSkipped = (repository.skipped_weight_files || []).length + (repository.skipped_non_weight_files || []).length;
if (selectedScanned + selectedSkipped !== selectedExpected) {
  throw new Error(`Selected file accounting mismatch: expected=${selectedExpected} scanned=${selectedScanned} skipped=${selectedSkipped}`);
}

const apiTreeUrl = `https://huggingface.co/api/models/${repoId}/tree/${revision}?recursive=true&limit=1000`;
const treeResponse = await fetch(apiTreeUrl, { headers: { "User-Agent": "Model-security-validation/0.1 (read-only public Hub benchmark; static analysis only)" }, signal: AbortSignal.timeout(20_000) });
if (!treeResponse.ok) throw new Error(`Independent Hub tree listing returned HTTP ${treeResponse.status}.`);
const independentTree = await treeResponse.json();
const independentFileCount = Array.isArray(independentTree) ? independentTree.filter((entry) => entry.type === "file").length : -1;
if (independentFileCount !== repository.repository_file_count) {
  throw new Error(`Independent tree file count ${independentFileCount} did not match app count ${repository.repository_file_count}.`);
}
const independentPaths = new Set((independentTree || []).filter((entry) => entry.type === "file").map((entry) => entry.path));
const appPaths = new Set((repository.file_inventory || []).map((entry) => entry.path));
const unaccountedPaths = [...independentPaths].filter((filePath) => !appPaths.has(filePath));
const unexpectedPaths = [...appPaths].filter((filePath) => !independentPaths.has(filePath));
if (unaccountedPaths.length || unexpectedPaths.length || appPaths.size !== independentFileCount) {
  throw new Error(`App inventory paths differ from independent Hub inventory: missing=${JSON.stringify(unaccountedPaths)} unexpected=${JSON.stringify(unexpectedPaths)}`);
}

const verifyResponse = await fetch(`${baseUrl}/api/evidence/verify/${encodeURIComponent(result.scan_id)}`, {
  headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15_000),
});
const verification = await verifyResponse.json();
if (!verifyResponse.ok || verification.chain?.valid !== true || verification.record_present !== true) throw new Error(`Persisted scan evidence did not verify: HTTP ${verifyResponse.status} ${JSON.stringify(verification)}`);

const summary = {
  evidence_class: "REAL_TOOL",
  input_evidence_class: "REAL_MODEL",
  started_at_utc: startedAt,
  finished_at_utc: new Date().toISOString(),
  model: { repo_id: repoId, revision, source: "Hugging Face public model repository" },
  authenticated_path: { first_run_claim: "test-instance normal claim flow", scan_http_status: response.status },
  independent_inventory: { source: "Hugging Face recursive tree API", file_count: independentFileCount, matches_app_file_count: true, exact_path_match: true },
  app_scan: {
    scan_id: result.scan_id,
    bytes_range_read: repository.bytes_range_read,
    budget_per_repository_bytes: 50 * 1024 * 1024,
    repository_file_count: repository.repository_file_count,
    selected_weight_files: repository.expected_weight_files,
    scanned_weight_files: repository.scanned_weight_files.length,
    skipped_weight_files: repository.skipped_weight_files.length,
    selected_non_weight_files: repository.expected_non_weight_files,
    scanned_non_weight_files: repository.scanned_non_weight_files.length,
    skipped_non_weight_files: repository.skipped_non_weight_files.length,
    rejected_file_count: repository.rejected_file_count,
    coverage_complete_for_selected_weights: repository.weight_coverage_complete,
    coverage_complete_for_selected_configs_and_code: repository.config_and_code_coverage_complete,
    selected_scanned_plus_skipped_reconciles: true,
    skipped_files: [...repository.skipped_weight_files, ...repository.skipped_non_weight_files],
    range_method: "HTTP Range; file-body GET without Range is not used in the Hub scanner path",
  },
  evidence_verification: verification,
  per_file_tool_summaries: [
    ...(repository.scanned_weight_files || []), ...(repository.scanned_non_weight_files || []),
  ].map((file) => ({ path: file.path, scan_id: file.scan_id, verdict: file.verdict, coverage_class: file.coverage_class, bytes_inspected: file.bytes_inspected, bytes_skipped: file.bytes_skipped })),
};

// Real tiered-range regression target. This model contains a >25 MiB SafeTensors
// weight so it must be analyzed as remote ranges and never as generated JSON.
const rangeModel = { repo_id: "google-t5/t5-small", revision: "df1b051c49625cf57a3d0d8d3863ed4d13564fe4" };
const rangeResponse = await fetch(`${baseUrl}/api/scans`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  body: JSON.stringify({ source_type: "huggingface", hf_repo: `${rangeModel.repo_id}@${rangeModel.revision}`, project_id: "stage-a-range-regression" }),
  signal: AbortSignal.timeout(300_000),
});
const rangeResult = await rangeResponse.json();
if (rangeResponse.status !== 201) throw new Error(`Pinned tiered-range regression scan returned HTTP ${rangeResponse.status}: ${JSON.stringify(rangeResult)}`);
const rangeRepo = rangeResult.hf_repository_scan;
if (rangeRepo?.repo_id !== rangeModel.repo_id || rangeRepo?.resolved_revision !== rangeModel.revision) throw new Error("Tiered-range result lost pinned model identity.");
const rangeFiles = rangeRepo.scanned_weight_files.filter((file) => file.coverage_class !== "FULL");
if (!rangeFiles.length) throw new Error("Pinned regression model did not exercise the tiered remote-range path.");
const rangeDetails = [];
for (const file of rangeFiles) {
  const detailResponse = await fetch(`${baseUrl}/api/scans/${encodeURIComponent(file.scan_id)}`, {
    headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15_000),
  });
  const detail = await detailResponse.json();
  if (!detailResponse.ok || !detail.remote_range_scan) throw new Error(`Tiered range result was not persisted as real range inspection: ${file.path}`);
  if (detail.artifact.size_bytes !== file.size_bytes || detail.remote_range_scan.total_bytes !== file.size_bytes) throw new Error(`Tiered range result reports a fabricated artifact size: ${file.path}`);
  if (detail.artifact.sha256_kind !== detail.remote_range_scan.sha256_kind) throw new Error(`Artifact digest kind is ambiguous or inconsistent: ${file.path}`);
  if (detail.remote_range_scan.coverage_class !== file.coverage_class) throw new Error(`Tiered range coverage differs between file and scan records: ${file.path}`);
  if (detail.consensus.per_tool.some((tool) => ["modelscan", "fickling", "modelaudit"].includes(tool.tool) && tool.outcome !== "not_applicable")) {
    throw new Error(`A full-artifact scanner was run on range-only bytes: ${file.path}`);
  }
  if (detail.findings.some((finding) => finding.title === "Malformed SafeTensors header length exceeds artifact bounds" && detail.artifact.size_bytes > 25 * 1024 * 1024 && detail.remote_range_scan.bytes_inspected < 1024)) {
    throw new Error(`Tiered SafeTensors finding appears to have been generated from a non-artifact summary buffer: ${file.path}`);
  }
  rangeDetails.push({ path: file.path, scan_id: file.scan_id, size_bytes: file.size_bytes, coverage_class: file.coverage_class, bytes_inspected: file.bytes_inspected, bytes_skipped: file.bytes_skipped, sha256_kind: detail.artifact.sha256_kind, full_file_scanners: detail.consensus.per_tool.filter((tool) => ["modelscan", "fickling", "modelaudit"].includes(tool.tool)).map((tool) => ({ tool: tool.tool, outcome: tool.outcome })) });
}
const rangeVerifyResponse = await fetch(`${baseUrl}/api/evidence/verify/${encodeURIComponent(rangeResult.scan_id)}`, {
  headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15_000),
});
const rangeVerification = await rangeVerifyResponse.json();
if (!rangeVerifyResponse.ok || rangeVerification.chain?.valid !== true || rangeVerification.record_present !== true) throw new Error("Tiered range scan signed evidence did not verify.");
summary.tiered_range_regression = {
  model: rangeModel,
  scan_id: rangeResult.scan_id,
  repository_file_count: rangeRepo.repository_file_count,
  range_bytes_read: rangeRepo.bytes_range_read,
  scanned_range_weight_files: rangeDetails,
  evidence_verification: rangeVerification,
  synthetic_summary_scanned_as_original_artifact: false,
};
fs.writeFileSync(path.join(evidenceDir, "hub-range-smoke.json"), `${JSON.stringify(summary, null, 2)}\n`, { flag: "wx" });
console.log(JSON.stringify(summary, null, 2));
