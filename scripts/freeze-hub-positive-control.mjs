import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const runDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/hub-positive-control-freeze");
if (!runDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Raw Hub metadata must be saved under evidence/runs/.");
fs.mkdirSync(runDir, { recursive: true });
const repoId = "ProtectAI/modelscan-test-models";
const filePath = "pytorch/model_with_system_call.bin";
const userAgent = "Model-security-validation/0.1 (read-only static scanner positive control)";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function getJson(url, file) {
  const response = await fetch(url, { headers: { "User-Agent": userAgent, Accept: "application/json" }, signal: AbortSignal.timeout(20_000) });
  const raw = await response.text();
  fs.writeFileSync(path.join(runDir, file), JSON.stringify({ url, status: response.status, headers: Object.fromEntries(response.headers.entries()), body: raw }, null, 2) + "\n", { flag: "wx" });
  if (response.status === 429) throw new Error("Hugging Face returned HTTP 429; stop and retry another time.");
  if (!response.ok) throw new Error(`Hugging Face returned HTTP ${response.status} for ${url}.`);
  return { body: JSON.parse(raw), headers: response.headers };
}

const encoded = repoId.split("/").map(encodeURIComponent).join("/");
const meta = await getJson(`https://huggingface.co/api/datasets/${encoded}/revision/main`, "metadata.json");
if (meta.body.private || meta.body.gated || !/^[0-9a-f]{40}$/i.test(meta.body.sha || "")) throw new Error("Positive-control repository is not a public, pinned dataset revision.");
await sleep(1_000);
const tree = await getJson(`https://huggingface.co/api/datasets/${encoded}/tree/${meta.body.sha}?recursive=true&limit=1000`, "tree.json");
if (!Array.isArray(tree.body)) throw new Error("Positive-control recursive tree was not a file list.");
const matching = tree.body.filter((entry) => entry.type === "file" && entry.path === filePath);
if (matching.length !== 1 || !Number.isSafeInteger(matching[0].size) || matching[0].size <= 0 || matching[0].size > 25 * 1024 * 1024) throw new Error("Expected one bounded official scanner demonstration file was not found.");
const rawControl = {
  protocol: "OFFICIAL_HUB_MODEL_SCAN_POSITIVE_CONTROL",
  evidence_class: "REAL_INTERNET_METADATA",
  repository: repoId,
  revision: meta.body.sha,
  file_path: filePath,
  file_size_bytes: matching[0].size,
  lfs_sha256: matching[0].lfs?.oid?.match(/^sha256:([a-f0-9]{64})$/i)?.[1] || null,
  source_terms: "https://huggingface.co/docs/hub/security-protectai",
  source_demonstration: "https://github.com/ndouglas-cloudsmith/huggingface-kubernetes",
  handling: "Static scanning only. Never import, deserialize, load, or execute the artifact.",
  full_repository_file_count: tree.body.filter((entry) => entry.type === "file").length,
  frozen_at_utc: new Date().toISOString(),
  raw_api_evidence_dir: path.relative(process.cwd(), runDir),
};
const canonical = JSON.stringify(rawControl, null, 2) + "\n";
const manifestPath = path.resolve("benchmarks/modelscan-positive-control.json");
fs.writeFileSync(manifestPath, canonical, { flag: "wx" });
console.log(JSON.stringify({ manifest: path.relative(process.cwd(), manifestPath), sha256: crypto.createHash("sha256").update(canonical).digest("hex"), ...rawControl }, null, 2));
