import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const checks = {
  'CAP-SCAN-SAFETENSORS': ['src/tests/range_scan.test.ts', [
    'applies tensor shape and dtype integrity checks to local files',
    'inspects a 140 GB virtual file using header ranges only and reports coverage',
    'flags lying tensor offsets without reading tensor bytes',
  ]],
  'CAP-SCAN-ONNX': ['src/tests/onnx_stream.test.ts', [
    'inspects late operators beyond the legacy prefix and all floating payload bytes',
    'parses nested graphs, functions and external metadata across single-byte boundaries',
    'streams real HTTP ranges with full digest and external offsets, and preserves budget gaps',
  ]],
  'CAP-EVIDENCE-INGEST': ['src/tests/evidence_store.test.ts', [
    'ingests reports idempotently and answers findings, coverage-first, diff, and recursive relationship queries',
    'merges duplicate finding fingerprints without dropping tool or evidence observations',
    'appends repository BOM enrichment without rewriting the signed artifact evidence',
  ]],
  'CAP-EVIDENCE-VERIFY': ['src/tests/evidence_store.test.ts', [
    'retains signed repository inventory independently of the original artifact and isolates tenants',
    'rejects evidence updates and detects a byte-level record mutation',
  ]],
  'CAP-DB-SQLITE': ['src/tests/postgres_and_sqlite_queue.test.ts', [
    'passes full enterprise queue, worker, lease-reclaim, DLQ & backup/restore suite on SQLite',
  ]],
};

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function exerciseRuntimeCapabilities(root) {
  const runId = `${new Date().toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}-runtime-qualification`;
  const evidence = path.join('evidence', 'runs', runId);
  const directory = path.join(root, evidence);
  fs.mkdirSync(directory, { recursive: true });
  const raw = path.join(directory, 'vitest.json');
  const files = [...new Set(Object.values(checks).map(([file]) => file))];
  const source = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8', timeout: 5000 });
  const revision = source.stdout?.trim();
  const worktree = spawnSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8', timeout: 5000 });
  const sourceClean = worktree.status === 0 && worktree.stdout.trim() === '';
  const run = spawnSync(process.execPath, [path.join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...files, '--reporter=json', `--outputFile=${raw}`],
    { cwd: root, encoding: 'utf8', timeout: 120_000, maxBuffer: 2 * 1024 * 1024, windowsHide: true });
  fs.writeFileSync(path.join(directory, 'vitest.log'), `${run.stdout || ''}\n${run.stderr || ''}\n${run.error?.message || ''}`);
  const proofs = {};
  if (run.status !== 0 || !fs.existsSync(raw) || !sourceClean || !/^[a-f0-9]{40,64}$/.test(revision || '')) return { evidence, proofs };

  const bytes = fs.readFileSync(raw);
  const report = JSON.parse(bytes.toString('utf8'));
  if (report.success !== true) return { evidence, proofs };
  for (const [id, [file, titles]] of Object.entries(checks)) {
    const suite = report.testResults.filter(candidate => path.relative(root, candidate.name).split(path.sep).join('/') === file);
    if (suite.length !== 1) continue;
    const observations = titles.map(title => suite[0].assertionResults.filter(assertion => assertion.title === title));
    if (!observations.every(matches => matches.length === 1 && matches[0].status === 'passed')) continue;
    const proof = {
      run_id: runId, revision, capability_id: id, status: 'PASS', scope: 'RUNTIME_CAPABILITY',
      source_clean: sourceClean,
      runtime: { platform: process.platform, node: process.version },
      raw_test_report_sha256: sha256(bytes),
      test_source_sha256: sha256(fs.readFileSync(path.join(root, file))),
      observations: observations.map(([assertion]) => ({ file, test: assertion.fullName, status: assertion.status, duration_ms: assertion.duration })),
    };
    const proofPath = path.join(evidence, `${id}.json`);
    const payload = JSON.stringify(proof, null, 2) + '\n';
    fs.writeFileSync(path.join(root, proofPath), payload);
    proofs[id] = { path: proofPath, sha256: sha256(payload), run_id: runId };
  }
  return { evidence, proofs };
}
