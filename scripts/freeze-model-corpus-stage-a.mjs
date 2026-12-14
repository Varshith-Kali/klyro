import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const outputPath = path.resolve("benchmarks/model-corpus-stage-a.json");
const runDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/model-corpus");
if (!runDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Raw Hub discovery evidence must stay under evidence/runs/.");
fs.mkdirSync(runDir, { recursive: true });
fs.mkdirSync(path.dirname(outputPath), { recursive: true });
if (fs.existsSync(outputPath)) throw new Error(`Refusing to overwrite frozen corpus manifest: ${outputPath}`);

const queries = ["safetensors", "gguf", "onnx", "pytorch", "tf"];
const userAgent = "Model-security-validation/0.1 (read-only public Hub benchmark; static analysis only)";
const requestLog = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function getJson(url, name) {
  const startedAt = new Date().toISOString();
  const response = await fetch(url, { headers: { "User-Agent": userAgent, Accept: "application/json" }, signal: AbortSignal.timeout(20_000) });
  const headers = Object.fromEntries(response.headers.entries());
  const raw = await response.text();
  const rawPath = path.join(runDir, `${String(requestLog.length + 1).padStart(3, "0")}-${name}.json`);
  fs.writeFileSync(rawPath, raw, { flag: "wx" });
  requestLog.push({ url, started_at_utc: startedAt, status: response.status, headers, raw_file: path.basename(rawPath), response_bytes: Buffer.byteLength(raw) });
  if (response.status === 429) throw new Error(`Hugging Face returned 429; stopped discovery politely. See ${rawPath} and response headers.`);
  if (!response.ok) throw new Error(`Hugging Face returned HTTP ${response.status} for ${name}; see ${rawPath}.`);
  return { body: JSON.parse(raw), headers };
}

const candidatesByFormat = new Map();
for (const format of queries) {
  const url = new URL("https://huggingface.co/api/models");
  url.search = new URLSearchParams({ filter: format, sort: "downloads", direction: "-1", limit: "100", full: "true" }).toString();
  const { body, headers } = await getJson(url.toString(), `models-${format}`);
  if (!Array.isArray(body)) throw new Error(`Model list for ${format} was not an array.`);
  candidatesByFormat.set(format, body.filter((item) => item?.id && item?.sha && !item.private && !item.gated)
    .map((item) => ({ id: item.id, sha: item.sha, downloads: Number(item.downloads || 0), likes: Number(item.likes || 0), tags: item.tags || [], format_filter: format })));
  const remaining = headers.ratelimit || null;
  if (remaining && /r=0(?:\D|$)/.test(remaining)) throw new Error(`Hub API rate limit is exhausted; stopped after ${format}.`);
  await sleep(1_000);
}

const chosen = [];
const usedIds = new Set();
for (const format of queries) {
  let count = 0;
  for (const candidate of candidatesByFormat.get(format) || []) {
    if (usedIds.has(candidate.id)) continue;
    chosen.push(candidate);
    usedIds.add(candidate.id);
    if (++count === 10) break;
  }
}
if (chosen.length < 50) {
  const fallback = candidatesByFormat.get("safetensors") || [];
  for (const candidate of fallback) {
    if (usedIds.has(candidate.id)) continue;
    chosen.push(candidate);
    usedIds.add(candidate.id);
    if (chosen.length === 50) break;
  }
}
if (chosen.length !== 50) throw new Error(`Only ${chosen.length} distinct ungated public models were discovered; refusing to label an undersized corpus as Stage A.`);

const models = [];
for (const candidate of chosen) {
  const repo = candidate.id.split("/").map(encodeURIComponent).join("/");
  const metadataUrl = `https://huggingface.co/api/models/${repo}?blobs=true`;
  const { body: metadata } = await getJson(metadataUrl, `metadata-${candidate.id.replace(/[^a-zA-Z0-9]+/g, "_")}`);
  if (metadata.id !== candidate.id || metadata.sha !== candidate.sha || metadata.private || metadata.gated) {
    throw new Error(`Repository identity, revision or access state changed during freeze for ${candidate.id}; restart the manifest build.`);
  }
  let treeUrl = `https://huggingface.co/api/models/${repo}/tree/${encodeURIComponent(candidate.sha)}?recursive=true&limit=1000`;
  const tree = [];
  let treePages = 0;
  while (treeUrl) {
    const { body: page, headers } = await getJson(treeUrl, `tree-${candidate.id.replace(/[^a-zA-Z0-9]+/g, "_")}-page-${treePages + 1}`);
    if (!Array.isArray(page)) throw new Error(`Pinned tree response for ${candidate.id} was not an array.`);
    tree.push(...page);
    treePages += 1;
    if (treePages > 50) throw new Error(`Tree for ${candidate.id} exceeded the 50-page safety cap.`);
    const next = headers.link?.match(/<([^>]+)>\s*;\s*rel="next"/i)?.[1];
    treeUrl = next ? new URL(next, treeUrl).toString() : "";
    if (treeUrl && new URL(treeUrl).hostname !== "huggingface.co") throw new Error(`Unexpected pagination host for ${candidate.id}.`);
    if (treeUrl) await sleep(1_000);
  }
  const files = tree.filter((entry) => entry.type === "file").map((entry) => ({
    path: entry.path,
    size_bytes: Number.isSafeInteger(entry.size) ? entry.size : null,
    lfs_sha256: entry.lfs?.oid?.match(/^sha256:([a-f0-9]{64})$/i)?.[1] || null,
    lfs_size_bytes: Number.isSafeInteger(entry.lfs?.size) ? entry.lfs.size : null,
  })).sort((a, b) => a.path.localeCompare(b.path));
  const totalSizeBytes = files.reduce((sum, file) => sum + (file.size_bytes ?? 0), 0);
  const weightFiles = files.filter((file) => /\.(safetensors|bin|pt|pth|pkl|pickle|ckpt|gguf|onnx|h5|keras|msgpack)$/i.test(file.path));
  const observedFormatTags = candidate.tags.filter((tag) => ["safetensors", "gguf", "onnx", "pytorch", "tf", "keras"].includes(tag));
  models.push({
    repo_id: candidate.id,
    revision: candidate.sha,
    source_filter: candidate.format_filter,
    format_tags: observedFormatTags,
    downloads_at_freeze: candidate.downloads,
    likes_at_freeze: candidate.likes,
    gated: false,
    private: false,
    repository_file_count: files.length,
    repository_listing_complete: true,
    tree_pages_observed: treePages,
    total_repository_bytes_metadata: totalSizeBytes,
    repository_size_stratum: totalSizeBytes < 50 * 1024 * 1024 ? "<50MiB" : totalSizeBytes < 500 * 1024 * 1024 ? "50-500MiB" : ">500MiB",
    weight_file_count: weightFiles.length,
    weight_file_bytes_metadata: weightFiles.reduce((sum, file) => sum + (file.size_bytes ?? 0), 0),
    files,
  });
  await sleep(1_000);
}

const seed = {
  protocol: "MODEL_SCAN_STAGE_A",
  evidence_class: "REAL_INTERNET_METADATA",
  frozen_at_utc: new Date().toISOString(),
  source: "Hugging Face public model API and pinned recursive model trees",
  source_terms: "https://huggingface.co/docs/hub/api",
  rate_limit_guidance: "https://huggingface.co/docs/hub/en/rate-limits",
  request_user_agent: userAgent,
  raw_request_log: path.relative(process.cwd(), path.join(runDir, "hub-requests.json")),
  budget: { max_bytes_per_model: 50 * 1024 * 1024, max_bytes_total: 1024 * 1024 * 1024, model_files_read_by_range_only: true },
  selection: { query_filters: queries, sort: "downloads descending", unique_models: models.length, gated_or_private_included: false },
  models,
};
const canonical = JSON.stringify(seed, null, 2) + "\n";
const manifestHash = crypto.createHash("sha256").update(canonical).digest("hex");
fs.writeFileSync(outputPath, canonical, { flag: "wx" });
fs.writeFileSync(path.join(runDir, "hub-requests.json"), JSON.stringify({ request_count: requestLog.length, requests: requestLog }, null, 2) + "\n", { flag: "wx" });
console.log(JSON.stringify({ status: "FROZEN", manifest: path.relative(process.cwd(), outputPath), sha256: manifestHash, model_count: models.length, request_count: requestLog.length, formats: Object.fromEntries(queries.map((format) => [format, models.filter((model) => model.source_filter === format).length])), size_strata: Object.fromEntries(["<50MiB", "50-500MiB", ">500MiB"].map((stratum) => [stratum, models.filter((model) => model.repository_size_stratum === stratum).length])), total_repository_file_rows: models.reduce((sum, model) => sum + model.repository_file_count, 0), raw_evidence_dir: path.relative(process.cwd(), runDir) }, null, 2));
