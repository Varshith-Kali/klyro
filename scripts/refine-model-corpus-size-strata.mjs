import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const sourcePath = path.resolve("benchmarks/model-corpus-stage-a.json");
const outputPath = path.resolve("benchmarks/model-corpus-stage-a-v2.json");
const runDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/model-corpus-refinement");
if (!runDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Refinement evidence must stay under evidence/runs/.");
if (!fs.existsSync(sourcePath) || fs.existsSync(outputPath)) throw new Error("Expected frozen Stage A v1 and no existing Stage A v2 manifest.");
fs.mkdirSync(runDir, { recursive: true });
const base = JSON.parse(fs.readFileSync(sourcePath, "utf8"));
const userAgent = "Model-security-validation/0.1 (read-only public Hub benchmark; static analysis only)";
const requests = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function getJson(url, name) {
  const response = await fetch(url, { headers: { "User-Agent": userAgent, Accept: "application/json" }, signal: AbortSignal.timeout(20_000) });
  const raw = await response.text();
  const rawFile = `${String(requests.length + 1).padStart(3, "0")}-${name}.json`;
  fs.writeFileSync(path.join(runDir, rawFile), raw, { flag: "wx" });
  requests.push({ url, status: response.status, headers: Object.fromEntries(response.headers.entries()), raw_file: rawFile, response_bytes: Buffer.byteLength(raw) });
  if (response.status === 429) throw new Error(`Hub rate limit returned 429; stopped immediately. Raw response: ${rawFile}`);
  if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}; raw response: ${rawFile}`);
  return { body: JSON.parse(raw), headers: response.headers };
}

const query = new URL("https://huggingface.co/api/models");
query.search = new URLSearchParams({ search: "tiny", filter: "safetensors", sort: "downloads", direction: "-1", limit: "100", full: "true" }).toString();
const { body: candidates } = await getJson(query.toString(), "tiny-safetensors-candidates");
if (!Array.isArray(candidates)) throw new Error("Tiny model search did not return a list.");
const known = new Set(base.models.map((model) => model.repo_id));
const small = [];
for (const candidate of candidates) {
  if (!candidate?.id || !candidate.sha || candidate.private || candidate.gated || known.has(candidate.id)) continue;
  const repo = candidate.id.split("/").map(encodeURIComponent).join("/");
  const { body: metadata } = await getJson(`https://huggingface.co/api/models/${repo}?blobs=true`, `metadata-${candidate.id.replace(/[^a-zA-Z0-9]+/g, "_")}`);
  if (metadata.sha !== candidate.sha || metadata.private || metadata.gated) throw new Error(`Identity/access state changed while freezing ${candidate.id}.`);
  const siblings = (metadata.siblings || []).filter((file) => Number.isSafeInteger(file.size));
  const totalSize = siblings.reduce((sum, file) => sum + file.size, 0);
  if (totalSize < 50 * 1024 * 1024) small.push({ candidate, metadata, totalSize });
  if (small.length === 10) break;
  await sleep(1_000);
}
if (small.length < 10) throw new Error(`Only ${small.length} public tiny safetensors repositories under 50 MiB found; no unbalanced replacement manifest written.`);

const replacements = [];
for (const { candidate, metadata, totalSize } of small) {
  const repo = candidate.id.split("/").map(encodeURIComponent).join("/");
  const tree = [];
  let url = `https://huggingface.co/api/models/${repo}/tree/${encodeURIComponent(candidate.sha)}?recursive=true&limit=1000`;
  let pageCount = 0;
  while (url) {
    const { body: page, headers } = await getJson(url, `tree-${candidate.id.replace(/[^a-zA-Z0-9]+/g, "_")}-${pageCount + 1}`);
    if (!Array.isArray(page)) throw new Error(`Tree page for ${candidate.id} was not an array.`);
    tree.push(...page);
    pageCount += 1;
    if (pageCount > 50) throw new Error(`Tree page safety limit hit for ${candidate.id}.`);
    const next = headers.get("link")?.match(/<([^>]+)>\s*;\s*rel="next"/i)?.[1];
    url = next ? new URL(next, url).toString() : "";
    if (url && new URL(url).hostname !== "huggingface.co") throw new Error(`Unexpected pagination host for ${candidate.id}.`);
    if (url) await sleep(1_000);
  }
  const files = tree.filter((entry) => entry.type === "file").map((entry) => ({
    path: entry.path,
    size_bytes: Number.isSafeInteger(entry.size) ? entry.size : null,
    lfs_sha256: entry.lfs?.oid?.match(/^sha256:([a-f0-9]{64})$/i)?.[1] || null,
    lfs_size_bytes: Number.isSafeInteger(entry.lfs?.size) ? entry.lfs.size : null,
  })).sort((a, b) => a.path.localeCompare(b.path));
  const treeSize = files.reduce((sum, file) => sum + (file.size_bytes ?? 0), 0);
  if (treeSize >= 50 * 1024 * 1024 || treeSize !== totalSize) throw new Error(`Metadata/tree size mismatch or size stratum changed for ${candidate.id}: siblings=${totalSize} tree=${treeSize}.`);
  replacements.push({
    repo_id: candidate.id,
    revision: candidate.sha,
    source_filter: "safetensors",
    format_tags: (candidate.tags || []).filter((tag) => ["safetensors", "gguf", "onnx", "pytorch", "tf", "keras"].includes(tag)),
    downloads_at_freeze: Number(candidate.downloads || 0),
    likes_at_freeze: Number(candidate.likes || 0),
    gated: false,
    private: false,
    repository_file_count: files.length,
    repository_listing_complete: true,
    tree_pages_observed: pageCount,
    total_repository_bytes_metadata: treeSize,
    repository_size_stratum: "<50MiB",
    weight_file_count: files.filter((file) => /\.(safetensors|bin|pt|pth|pkl|pickle|ckpt|gguf|onnx|h5|keras|msgpack)$/i.test(file.path)).length,
    weight_file_bytes_metadata: files.filter((file) => /\.(safetensors|bin|pt|pth|pkl|pickle|ckpt|gguf|onnx|h5|keras|msgpack)$/i.test(file.path)).reduce((sum, file) => sum + (file.size_bytes ?? 0), 0),
    files,
  });
  await sleep(1_000);
}

const removeIds = new Set(base.models.filter((model) => model.source_filter === "safetensors")
  .sort((a, b) => b.total_repository_bytes_metadata - a.total_repository_bytes_metadata).slice(0, 10).map((model) => model.repo_id));
const retained = base.models.filter((model) => !removeIds.has(model.repo_id));
if (retained.length !== 40) throw new Error(`Expected 40 retained Stage A models, got ${retained.length}.`);
const revised = {
  ...base,
  frozen_at_utc: new Date().toISOString(),
  supersedes: { manifest: "benchmarks/model-corpus-stage-a.json", reason: "initial selection contained no repositories below 50 MiB; Stage A size stratification was improved before any scan ran" },
  selection: { ...base.selection, size_stratified_replacements: 10, distinct_models: 50 },
  models: [...retained, ...replacements],
};
const canonical = JSON.stringify(revised, null, 2) + "\n";
const hash = crypto.createHash("sha256").update(canonical).digest("hex");
fs.writeFileSync(outputPath, canonical, { flag: "wx" });
fs.writeFileSync(path.join(runDir, "refinement-requests.json"), JSON.stringify({ request_count: requests.length, replaced_repo_ids: [...removeIds], requests }, null, 2) + "\n", { flag: "wx" });
console.log(JSON.stringify({ status: "FROZEN_V2", manifest: path.relative(process.cwd(), outputPath), sha256: hash, models: revised.models.length, size_strata: Object.fromEntries(["<50MiB", "50-500MiB", ">500MiB"].map((stratum) => [stratum, revised.models.filter((model) => model.repository_size_stratum === stratum).length])), replaced_large_safetensors: removeIds.size, new_under_50MiB: replacements.length, request_count: requests.length, raw_evidence_dir: path.relative(process.cwd(), runDir) }, null, 2));
