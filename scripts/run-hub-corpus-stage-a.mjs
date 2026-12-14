import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const baseUrl = process.env.TEST_INSTANCE_URL;
const token = process.env.TEST_INSTANCE_TOKEN;
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current");
const manifestArg = process.argv.slice(2).find((arg) => !arg.startsWith("--"));
const manifestPath = path.resolve(manifestArg || "benchmarks/model-corpus-stage-a-v2.json");
if (!baseUrl || !token) throw new Error("Stage A requires a fresh authenticated test instance.");
if (!evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Stage A evidence must stay under evidence/runs/.");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
if (manifest.models?.length !== 50 || manifest.budget?.max_bytes_total !== 1024 * 1024 * 1024) throw new Error("Stage A manifest or aggregate budget is invalid.");
const userAgent = manifest.request_user_agent;
const models = manifest.models;
const resumePath = process.argv.find((arg) => arg.startsWith("--resume="))?.slice("--resume=".length);
const priorResults = resumePath
  ? fs.readFileSync(path.resolve(resumePath), "utf8").split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line))
  : [];
const priorRepoIds = new Set(priorResults.map((result) => result.repo_id));
const modelOrder = [...models].sort((a, b) => {
  const sizeRank = (model) => model.repository_size_stratum === "<50MiB" ? 0 : model.repository_size_stratum === "50-500MiB" ? 1 : 2;
  return sizeRank(a) - sizeRank(b) || a.total_repository_bytes_metadata - b.total_repository_bytes_metadata || a.repo_id.localeCompare(b.repo_id);
});
const linesPath = path.join(evidenceDir, "hub-stage-a-results.jsonl");
const summaryPath = path.join(evidenceDir, "hub-stage-a-summary.json");
fs.writeFileSync(linesPath, "", { flag: "wx" });
const report = {
  evidence_class: "REAL_TOOL",
  input_evidence_class: "REAL_MODEL",
  manifest: path.relative(process.cwd(), manifestPath),
  manifest_sha256: crypto.createHash("sha256").update(JSON.stringify(manifest, null, 2) + "\n").digest("hex"),
  started_at_utc: new Date().toISOString(),
  budget: manifest.budget,
  total_range_bytes_observed: 0,
  results: [...priorResults],
};
const priorObservedBytes = priorResults.reduce((sum, result) => sum + (Number(result.bytes_range_read) || 0), 0);
const priorUnknownReservedBytes = priorResults.filter((result) => result.transport_error).reduce((sum, result) => sum + (Number(result.range_byte_budget_bytes) || manifest.budget.max_bytes_per_model), 0);
report.total_range_bytes_observed = priorObservedBytes;
report.total_range_bytes_unaccounted_max = priorUnknownReservedBytes;
report.resumed_from = resumePath ? path.relative(process.cwd(), path.resolve(resumePath)) : null;
report.scanned_repo_ids = [...priorRepoIds];
for (const prior of priorResults) fs.appendFileSync(linesPath, `${JSON.stringify({ ...prior, imported_from_prior_run: true })}\n`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

for (const model of modelOrder.filter((candidate) => !priorRepoIds.has(candidate.repo_id))) {
  const remainingModels = modelOrder.filter((candidate) => !priorRepoIds.has(candidate.repo_id)).length - report.results.filter((result) => !priorRepoIds.has(result.repo_id)).length;
  const remainingBudget = manifest.budget.max_bytes_total - report.total_range_bytes_observed - report.total_range_bytes_unaccounted_max;
  if (remainingBudget < 1) {
    report.stopped_reason = "aggregate budget reserve exhausted before next repository";
    break;
  }
  const perRepoBudget = Math.min(manifest.budget.max_bytes_per_model, Math.max(1, Math.floor(remainingBudget / Math.max(1, remainingModels))));
  const started = new Date().toISOString();
  let response;
  let body;
  try {
    response = await fetch(`${baseUrl}/api/scans`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "User-Agent": userAgent },
      body: JSON.stringify({ source_type: "huggingface", hf_repo: `${model.repo_id}@${model.revision}`, project_id: "stage-a-real-model-corpus", range_byte_budget_bytes: perRepoBudget }),
      signal: AbortSignal.timeout(300_000),
    });
    body = await response.json();
  } catch (error) {
    const result = { repo_id: model.repo_id, revision: model.revision, started_at_utc: started, finished_at_utc: new Date().toISOString(), range_byte_budget_bytes: perRepoBudget, bytes_range_read: null, transport_error: error instanceof Error ? error.message : String(error) };
    report.results.push(result);
    report.total_range_bytes_unaccounted_max += perRepoBudget;
    report.scanned_repo_ids.push(model.repo_id);
    fs.appendFileSync(linesPath, `${JSON.stringify(result)}\n`, { flag: "a" });
    await sleep(1_000);
    continue;
  }

  const repo = body.hf_repository_scan;
  const result = {
    repo_id: model.repo_id,
    revision: model.revision,
    started_at_utc: started,
    finished_at_utc: new Date().toISOString(),
    http_status: response.status,
    scan_id: body.scan_id || null,
    error: body.error || null,
    repository_file_count_manifest: model.repository_file_count,
    repository_file_count_app: repo?.repository_file_count ?? null,
    repository_listing_complete: repo?.repository_listing_complete ?? null,
    file_count_matches_manifest: repo?.repository_file_count === model.repository_file_count,
    inventory_paths_match_manifest: false,
    unaccounted_manifest_paths: [],
    unexpected_app_paths: [],
    bytes_range_read: repo?.bytes_range_read ?? 0,
    range_byte_budget_bytes: repo?.range_byte_budget_bytes ?? perRepoBudget,
    selected_weight_files: repo?.expected_weight_files ?? null,
    scanned_weight_files: repo?.scanned_weight_files?.length ?? 0,
    skipped_weight_files: repo?.skipped_weight_files?.length ?? 0,
    selected_non_weight_files: repo?.expected_non_weight_files ?? null,
    scanned_non_weight_files: repo?.scanned_non_weight_files?.length ?? 0,
    skipped_non_weight_files: repo?.skipped_non_weight_files?.length ?? 0,
    rejected_file_count: repo?.rejected_file_count ?? null,
    weight_coverage_complete: repo?.weight_coverage_complete ?? false,
    config_and_code_coverage_complete: repo?.config_and_code_coverage_complete ?? false,
    skipped_files: [...(repo?.skipped_weight_files || []), ...(repo?.skipped_non_weight_files || []), ...(body.skipped_files || [])],
  };
  if (Array.isArray(repo?.file_inventory)) {
    const manifestPaths = new Set(model.files.map((file) => file.path));
    const appPaths = new Set(repo.file_inventory.map((file) => file.path));
    result.unaccounted_manifest_paths = [...manifestPaths].filter((filePath) => !appPaths.has(filePath));
    result.unexpected_app_paths = [...appPaths].filter((filePath) => !manifestPaths.has(filePath));
    result.inventory_paths_match_manifest = result.unaccounted_manifest_paths.length === 0 && result.unexpected_app_paths.length === 0 && repo.file_inventory.length === model.repository_file_count;
  }

  if (result.bytes_range_read > manifest.budget.max_bytes_per_model) {
    result.budget_violation = "per-repository range byte cap exceeded";
    report.results.push(result);
    fs.appendFileSync(linesPath, `${JSON.stringify(result)}\n`, { flag: "a" });
    report.stopped_reason = "per-repository byte budget violated";
    break;
  }
  if (!repo && response.status !== 400 && response.status !== 401 && response.status !== 403 && response.status !== 404) {
    result.bytes_range_read = null;
    result.unaccounted_range_bytes_max = perRepoBudget;
    report.total_range_bytes_unaccounted_max += perRepoBudget;
  } else {
    report.total_range_bytes_observed += result.bytes_range_read;
  }
  report.scanned_repo_ids.push(model.repo_id);
  if (report.total_range_bytes_observed > manifest.budget.max_bytes_total) {
    result.budget_violation = "aggregate range byte cap exceeded";
    report.results.push(result);
    fs.appendFileSync(linesPath, `${JSON.stringify(result)}\n`, { flag: "a" });
    report.stopped_reason = "aggregate byte budget violated";
    break;
  }
  report.results.push(result);
  fs.appendFileSync(linesPath, `${JSON.stringify(result)}\n`, { flag: "a" });
  fs.writeFileSync(summaryPath, `${JSON.stringify({ ...report, updated_at_utc: new Date().toISOString() }, null, 2)}\n`);

  // A Hub HTTP 429 is a hard stop, even if the app wraps it in a 4xx response.
  const rateLimited = response.status === 429 || JSON.stringify(body).includes("HTTP 429") || JSON.stringify(body).includes("RATE_LIMITED");
  if (rateLimited) {
    report.stopped_reason = "Hub rate limit observed; stopped immediately as required by Hub terms";
    break;
  }
  if (response.status >= 500 || result.transport_error) {
    report.stopped_reason = `server failure HTTP ${response.status}`;
    break;
  }
  await sleep(1_000);
}

report.finished_at_utc = new Date().toISOString();
report.completed_repositories = report.results.length;
report.successful_repositories = report.results.filter((result) => result.http_status === 201).length;
report.inventory_matches = report.results.filter((result) => (result.http_status === 201 || result.http_status === 413) && result.inventory_paths_match_manifest).length;
report.scan_errors = report.results.filter((result) => result.http_status !== 201).map(({ repo_id, http_status, error, skipped_files }) => ({ repo_id, http_status, error, skipped_files }));
report.size_strata = Object.fromEntries(["<50MiB", "50-500MiB", ">500MiB"].map((stratum) => [stratum, report.results.filter((result) => models.find((model) => model.repo_id === result.repo_id)?.repository_size_stratum === stratum).length]));
report.aggregate_budget_reserved_max = report.total_range_bytes_observed + report.total_range_bytes_unaccounted_max;
report.stage_status = report.completed_repositories === 50
  && report.successful_repositories === 50
  && report.inventory_matches === 50
  && report.aggregate_budget_reserved_max <= manifest.budget.max_bytes_total
  && report.results.every((result) => !result.budget_violation)
  ? "STAGE_A_SCAN_PASS"
  : "STAGE_A_INCOMPLETE";
fs.writeFileSync(summaryPath, `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify({ summary: path.relative(process.cwd(), summaryPath), stage_status: report.stage_status, results: report.completed_repositories, successful: report.successful_repositories, inventory_matches: report.inventory_matches, total_range_bytes_observed: report.total_range_bytes_observed, total_range_bytes_unaccounted_max: report.total_range_bytes_unaccounted_max, aggregate_budget_reserved_max: report.aggregate_budget_reserved_max, size_strata: report.size_strata, stopped_reason: report.stopped_reason || null }, null, 2));
if (report.stage_status !== "STAGE_A_SCAN_PASS") process.exitCode = 1;
