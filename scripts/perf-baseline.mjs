import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { inspectByTaxonomy } from "../server/taxonomy.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const runDir = path.join(root, "evidence/runs/20261213T1034/perf-tmp");
fs.mkdirSync(runDir, { recursive: true });
const node = process.execPath;
const python = path.join(root, ".venvs/venv-scan/Scripts/python.exe");
const modelscan = path.join(root, ".venvs/venv-scan/Scripts/modelscan.exe");
const fickling = path.join(root, ".venvs/venv-scan/Scripts/fickling.exe");
const modelaudit = path.join(root, ".venvs/venv-scan/Scripts/modelaudit.exe");
const cdxgen = path.join(root, ".venvs/npm-tools/node_modules/@cdxgen/cdxgen/bin/cdxgen.js");
const aibom = path.join(root, ".venvs/venv-aibom/Scripts/aibom.exe");
const tiny = path.join(root, "data/real-models/tiny-gpt2/pytorch_model.bin");
const safe = path.join(root, "data/real-models/tiny-random-bert/model.safetensors");
const repetitions = 30;
const records = [];
const sampleLog = path.join(root, "evidence/runs/20261213T1034/perf-baseline-samples.jsonl");

function run(label, executable, args, evidenceClass, sample) {
  return new Promise((resolve) => {
    const start = performance.now();
    const child = spawn(executable, args, { cwd: root, windowsHide: true, stdio: ["ignore", "ignore", "ignore"] });
    let settled = false;
    const timeout = setTimeout(() => { child.kill(); finish({ exit_code: null, timed_out: true }); }, 60_000);
    function finish(status) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      const row = { label, evidence_class: evidenceClass, sample, duration_ms: performance.now() - start, ...status };
      fs.appendFileSync(sampleLog, `${JSON.stringify(row)}\n`);
      resolve(row);
    }
    child.once("error", (error) => finish({ exit_code: null, error: error.message }));
    child.once("close", (code, signal) => finish({ exit_code: code, signal: signal || null }));
  });
}
function pct(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  const i = (sorted.length - 1) * p;
  const lo = Math.floor(i), hi = Math.ceil(i);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (i - lo);
}
function summarize(label, rows) {
  const v = rows.map((r) => r.duration_ms);
  return { label, n: rows.length, failures: rows.filter((r) => r.exit_code !== 0).length, p50_ms: pct(v, .5), p95_ms: pct(v, .95), p99_ms: pct(v, .99), min_ms: Math.min(...v), max_ms: Math.max(...v) };
}
async function batch(label, executable, argsFor, mode, evidenceClass = "REAL_TOOL + REAL_MODEL") {
  const rows = [];
  // One unmeasured launch warms interpreter and filesystem caches for the warm group.
  if (mode === "warm-process-cold-os-cache") await run(label, executable, argsFor(-1), evidenceClass, "warmup");
  for (let i = 0; i < repetitions; i++) {
    const row = await run(label, executable, argsFor(i), evidenceClass, `${mode}-${i + 1}`);
    rows.push(row);
    records.push(row);
  }
  return summarize(`${label}/${mode}`, rows);
}

const tinyBytes = fs.readFileSync(tiny);
const nativeRows = [];
const serializationRows = [];
for (let i = 0; i < repetitions; i++) {
  let t = performance.now();
  const inspected = inspectByTaxonomy(path.basename(tiny), tinyBytes);
  nativeRows.push(performance.now() - t);
  t = performance.now();
  JSON.stringify({ verdict: inspected.verdict, support_tier: inspected.support_tier, findings: inspected.findings });
  serializationRows.push(performance.now() - t);
}
const summaries = [
  summarize("native parse+scan (in-process; no file read)", nativeRows.map((duration_ms) => ({ duration_ms, exit_code: 0 }))),
  summarize("result JSON serialization (in-process)", serializationRows.map((duration_ms) => ({ duration_ms, exit_code: 0 }))),
];

const singleVariants = [
  ["modelscan", modelscan, (i) => ["scan", "--path", tiny, "--reporting-format", "json"]],
  ["fickling", fickling, (i) => ["--check-safety", "--json-output", path.join(runDir, `fickling-${i}.json`), tiny]],
  ["modelaudit-no-cache", modelaudit, (i) => ["scan", tiny, "--format", "json", "--no-cache"]],
  ["modelaudit-default-cache", modelaudit, (i) => ["scan", tiny, "--format", "json"]],
];
for (const [label, exe, args] of singleVariants) {
  summaries.push(await batch(label, exe, args, "fresh-process-warm-filesystem"));
}

// Compare external process startup with the one-file analysis by scanning 50
// NTFS hard links to the exact same 2.5 MB REAL_MODEL; this adds no model bytes.
const batchDir = path.join(runDir, "tiny-gpt2-50-hardlinks");
fs.mkdirSync(batchDir, { recursive: true });
for (let i = 0; i < 50; i++) {
  const dest = path.join(batchDir, `tiny-copy-${String(i).padStart(2, "0")}.bin`);
  if (!fs.existsSync(dest)) fs.linkSync(tiny, dest);
}
summaries.push(await batch("modelscan-50-hardlinks-single-invocation", modelscan, () => ["scan", "--path", batchDir, "--reporting-format", "json"], "fresh-process-warm-filesystem"));
// ModelAudit's 50-path directory invocation hung in the initial uncapped
// experiment; it was interrupted. Keep that result in the report and do not
// repeat the full directory run here.

const cdxOut = path.join(runDir, "cdxgen-output.cdx.json");
const cdxArgs = [cdxgen, root, "--type", "js", "--no-recurse", "--profile", "ml", "--spec-version", "1.6", "--quiet", "--no-progress", "--output", cdxOut];
summaries.push(await batch("cdxgen-project-manifest-only", node, () => cdxArgs, "fresh-process-warm-filesystem", "REAL_TOOL"));

// The generator accepts a Hub model ID and may fetch registry metadata. Run it
// against the already downloaded TinyGPT2 ID; never request model weights.
const aibomOut = path.join(runDir, "aibom-tiny-gpt2.json");
const aibomRow = await run("owasp-aibom-hub-metadata-tiny-gpt2", aibom, ["sshleifer/tiny-gpt2", "--output", aibomOut], "REAL_TOOL + REAL_MODEL_METADATA", "single_existing_model_metadata_run");
records.push(aibomRow);
summaries.push({ label: "owasp-aibom-hub-metadata-tiny-gpt2", n: 1, note: "single exploratory real-tool run only; not N=30", p50_ms: aibomRow.duration_ms, p95_ms: null, p99_ms: null, exit_code: aibomRow.exit_code, timed_out: Boolean(aibomRow.timed_out) });

console.log(JSON.stringify({
  evidence_class: "REAL_TOOL; REAL_MODEL for model files; REAL_MODEL_METADATA for Hub model metadata",
  machine: { platform: process.platform, arch: process.arch, node: process.version, logical_cpus: os.cpus().length, total_memory_bytes: os.totalmem() },
  models: [
    { path: "data/real-models/tiny-gpt2/pytorch_model.bin", bytes: tinyBytes.length, sha256: "b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6" },
    { path: "data/real-models/tiny-random-bert/model.safetensors", bytes: fs.statSync(safe).size, sha256: "965f02b6a7e5520fc12f710e4e3b6132f697f1c8f648819553c5ade86752d2de" },
  ],
  repetitions_per_group: repetitions,
  definitions: { "fresh-process-warm-filesystem": "new child process for every sample; after a single warm-up; Windows OS cache not flushed, therefore this is not a cold-disk measurement", "modelscan-50-hardlinks-single-invocation": "50 zero-additional-data NTFS hardlinks to one exact real model; not 50 distinct models" },
  stage_boundaries: { process_spawn_and_import_and_tool_parse_scan: "combined external-tool wall time; tools do not expose separable timings", network: "included in OWASP metadata generator wall time when performed; not separately observable", database_writes: "NOT_RUN in direct CLI benchmark", queueing: "NOT_RUN in direct CLI benchmark", filesystem_read: "not separately instrumented for external tools" },
  summaries,
  samples: records,
}, null, 2));
