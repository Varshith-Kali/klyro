import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const checks = {
  'CAP-SCAN-PICKLE': ['src/tests/pickle_wire_hardening.test.ts', [
    'matches CPython-generated primitive controls across protocols 0–5 without treating quoted opcode bytes as calls',
    'rejects truncated operands, unknown padding, oversized frames and missing STOP',
    'records unknown constructors and BUILD targets instead of assuming safe reconstruction',
  ]],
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
  'CAP-SCAN-GGUF': ['src/tests/tiered_range_virtual.test.ts', [
    'validates the GGUF tensor directory after a large tokenizer array and rejects out-of-bounds storage',
  ]],
  'CAP-SCAN-CONSENSUS': ['tests/validation/part3_multitool_merge.test.ts', [
    'VAL-P2-05..08: parses recorded real-schema outputs for modelscan, fickling, modelaudit, and garak accurately',
    'VAL-P3-01..05: detects deliberate cross-tool disagreements and never suppresses a malicious catch with clean votes',
    'VAL-P3-06..08: degrades visibly (never silently clean) when tools are unavailable, crash, or time out',
  ]],
  'CAP-SCAN-FAILURE': ['src/tests/workers_cache_dag.test.ts', [
    'runs real Python persistent worker: health ping, honest tool_unavailable, job recycling, crash recovery, and timeout isolation',
    'deduplicates 50 hard links, skips symlinks, and isolates per-item timeouts without hanging the batch',
  ]],
  'CAP-HUB-GATE': ['tests/qa/hf_validation.test.ts', [
    'HF-01: parses repo IDs, URLs, hf://, branches, tags, commit SHAs, datasets & spaces',
    'HF-RANGE-01: fetches complete small artifacts with Range only and enforces the shared repository byte budget',
    'HF-04, HF-05, HF-06, HF-07: handles streaming, Range resume, LFS pointers, checksum mismatch, sharded sets, size caps & cache invalidation',
  ]],
  'CAP-SBOM-GENERATE': ['tests/qa/sbom_validation.test.ts', [
    'SBOM-01..10: measures >= 90% component recall/precision, version accuracy, license accuracy & dependency-edge accuracy across Python/Node/monorepo/Dockerfile/notebook/ML fixtures',
    'SBOM-18..20: handles edge cases cleanly (missing lockfile, conflicts, private registry, vendored, empty, binary-only, non-English card, malformed metadata) & external tool honesty',
  ]],
  'CAP-SBOM-SIGN': ['tests/qa/sbom_validation.test.ts', [
    'SBOM-13..17: verifies deterministic ordering, build-to-build diff, signed SBOM tamper rejection & OSV vulnerable vs fixed accuracy',
  ]],
  'CAP-SBOM-OSV': ['src/tests/redteam_osv_and_security.test.ts', [
    'verifies persistent OSV client freshness states, multi-ecosystem range logic, Postgres/SQLite stores, and deterministic signed BOMs',
  ]],
  'CAP-REDTEAM-GATE': ['src/tests/provider_policy.test.ts', [
    'fails closed for unreviewed hosts, aliases and malformed permission files',
    'enforces policy and revocation on actual loopback HTTP requests, including the legacy gateway',
  ]],
  'CAP-REDTEAM-CONTROLS': ['src/tests/redteam_v2.test.ts', [
    'enforces max_requests budget cap and emergency kill switch',
  ]],
  'CAP-POLICY-EVAL': ['src/tests/verdict_triage_policy.test.ts', [
    'validates YAML v2, applies project overrides, and honors active vs expired exceptions',
  ]],
  'CAP-TRIAGE': ['src/tests/verdict_triage_policy.test.ts', [
    'tracks lifecycle states, enforces mandatory suppression reason & future expiry, and records comments',
    'computes scan-to-scan regression diffs (new, fixed, persistent)',
  ]],
  'CAP-SIGN-VERIFY': ['src/tests/security_tenant_db.test.ts', [
    'rotates Ed25519 signing keys while still verifying pre-rotation and post-rotation bundles + offline CLI',
  ]],
  'CAP-OIDC-JWKS': ['src/tests/oidc_jwks.test.ts', [
    'pins RS256 and enforces signature, expiry, issuer, audience, and subject',
  ]],
  'CAP-AUTH-RBAC': [
    ['src/tests/security_tenant_db.test.ts', [
      'enforces strict Tenant A vs Tenant B IDOR isolation across scans, triage, and tenant lifecycle',
      'supports scoped API keys and development-only HS256 JWT verification',
    ]],
    ['src/tests/api_access_inventory.test.ts', [
      'protects every nonpublic route before handlers/body parsing, including future paths and aliases',
    ]],
  ],
  'CAP-QUEUE-WORKERS': [
    ['src/tests/jobs.test.ts', [
      'filters a background worker by kind without consuming unrelated queued work',
      'retries failed jobs with backoff and moves permanently failing jobs to DLQ',
      'persists checkpoints, recovers stalled running jobs on restart, and drains gracefully on shutdown',
    ]],
    ['src/tests/workers_cache_dag.test.ts', [
      'runs real Python persistent worker: health ping, honest tool_unavailable, job recycling, crash recovery, and timeout isolation',
    ]],
  ],
  'CAP-CACHE': ['src/tests/workers_cache_dag.test.ts', [
    'enforces composite cache key invalidation and achieves <50ms warm cache hits',
    'schedules scan DAG: cache short-circuit, parallel tools, off-critical-path SBOM unless policy requires it',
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
  'CAP-EVIDENCE-MIGRATE': ['src/tests/graph_audit.test.ts', [
    'migrates a signed legacy snapshot twice without changing the original signature or duplicating evidence',
  ]],
  'CAP-DB-SQLITE': ['src/tests/postgres_and_sqlite_queue.test.ts', [
    'passes full enterprise queue, worker, lease-reclaim, DLQ & backup/restore suite on SQLite',
  ]],
  'CAP-BACKUP-RESTORE': ['src/tests/security_tenant_db.test.ts', [
    'B11: verifies versioned migrations, SQLite backup & restore round-trip, retention prune, and tenant export/delete',
  ]],
  'CAP-API-CONTRACT': ['src/tests/failure_modes_and_contracts.test.ts', [
    'Part 3.1: every UI client route in src/api/client.ts matches live /api/openapi.json',
  ]],
  'CAP-API-INPUT': ['src/tests/failure_modes_and_contracts.test.ts', [
    'rejects malformed JSON and invalid detector inputs through the authenticated HTTP API',
  ]],
  'CAP-WEBHOOK': ['src/tests/failure_modes_and_contracts.test.ts', [
    'delivers signed webhooks and records HTTP retry and failure against a local receiver',
  ]],
  'CAP-TARGET-REGISTRY': ['src/tests/target_kit.test.ts', [
    'projects credential presence without exposing keys, checking quotas or granting permission',
    'expires terms and rejects duplicate identities, credential URLs and malformed metadata',
  ]],
  'CAP-NO-MODEL-LOAD': ['tests/qa/no_model_load_guard.test.ts', [
    'blocks pickle global resolution and model-runtime imports at runtime',
  ]],
};

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const postgresCheck = ['src/tests/postgres_and_sqlite_queue.test.ts', [
  'passes migrations up/down/up and full FOR UPDATE SKIP LOCKED parity suite on real PostgreSQL 15',
]];

export function exerciseRuntimeCapabilities(root) {
  const runId = `${new Date().toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}-runtime-qualification`;
  const evidence = path.join('evidence', 'runs', runId);
  const directory = path.join(root, evidence);
  fs.mkdirSync(directory, { recursive: true });
  const raw = path.join(directory, 'vitest.json');
  const selected = { ...checks };
  const postgresUrl = URL.parse(process.env.TEST_POSTGRES_URL || '');
  if (postgresUrl?.protocol === 'postgres:' && postgresUrl.hostname === '127.0.0.1' && postgresUrl.port) {
    selected['CAP-DB-POSTGRES'] = postgresCheck;
    selected['CAP-EVIDENCE-QUERY'] = [postgresCheck, ['src/tests/evidence_store.test.ts', [
      'ingests reports idempotently and answers findings, coverage-first, diff, and recursive relationship queries',
    ]]];
  }
  const contracts = Object.entries(selected).map(([id, entry]) => [id, typeof entry[0] === 'string' ? [entry] : entry]);
  const specifications = contracts.flatMap(([, files]) => files);
  const files = [...new Set(specifications.map(([file]) => file))];
  const titles = [...new Set(specifications.flatMap(([, names]) => names))];
  const filter = `(?:${titles.map(title => title.replace(/[.*+?^\${}()|[\]\\]/g, '\\$&')).join('|')})$`;
  const source = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8', timeout: 5000 });
  const revision = source.stdout?.trim();
  const tracked = spawnSync('git', ['status', '--porcelain', '-uno'], { cwd: root, encoding: 'utf8', timeout: 5000 });
  const untracked = spawnSync('git', ['ls-files', '--others', '--exclude-standard', '--',
    'server', 'shared', 'src', 'tests', 'tools', 'scripts', 'package.json', 'bun.lock', 'capabilities.json', 'vite.config.ts'],
  { cwd: root, encoding: 'utf8', timeout: 5000 });
  const sourceClean = tracked.status === 0 && tracked.stdout.trim() === '' && untracked.status === 0 && untracked.stdout.trim() === '';
  const vitest = path.join(root, 'node_modules/vitest/vitest.mjs');
  const run = spawnSync(process.execPath, [vitest, 'run', ...files, '--testNamePattern', filter, '--reporter=json', `--outputFile=${raw}`],
    { cwd: root, encoding: 'utf8', timeout: 120_000, maxBuffer: 2 * 1024 * 1024, windowsHide: true });
  fs.writeFileSync(path.join(directory, 'vitest.log'), `${run.stdout || ''}\n${run.stderr || ''}\n${run.error?.message || ''}`);
  fs.writeFileSync(path.join(directory, 'preflight.json'), JSON.stringify({
    revision: revision || null, revision_exit: source.status, source_clean: sourceClean,
    tracked_changes: tracked.stdout?.trim().split('\n').filter(Boolean).length ?? null,
    untracked_source_files: untracked.stdout?.trim().split('\n').filter(Boolean).length ?? null,
    tracked_check_exit: tracked.status, untracked_check_exit: untracked.status,
    vitest_exit: run.status, vitest_signal: run.signal, report_exists: fs.existsSync(raw),
  }, null, 2) + '\n');
  const proofs = {};
  if (run.status !== 0 || !fs.existsSync(raw) || !sourceClean || !/^[a-f0-9]{40,64}$/.test(revision || '')) return { evidence, proofs };

  const bytes = fs.readFileSync(raw);
  const report = JSON.parse(bytes.toString('utf8'));
  if (report.success !== true) return { evidence, proofs };
  for (const [id, requirements] of contracts) {
    const observations = requirements.flatMap(([file, titles]) => {
      const suites = report.testResults.filter(candidate => path.relative(root, candidate.name).split(path.sep).join('/') === file);
      return titles.map(title => ({file, matches: suites.length === 1 ? suites[0].assertionResults.filter(assertion => assertion.title === title) : []}));
    });
    if (!observations.every(({matches}) => matches.length === 1 && matches[0].status === 'passed')) continue;
    const proof = {
      run_id: runId, revision, capability_id: id, status: 'PASS', scope: 'RUNTIME_CAPABILITY',
      source_clean: sourceClean,
      runtime: { platform: process.platform, node: process.version },
      raw_test_report_sha256: sha256(bytes),
      test_sources_sha256: Object.fromEntries(requirements.map(([file]) => [file, sha256(fs.readFileSync(path.join(root, file)))])),
      observations: observations.map(({file, matches: [assertion]}) => ({ file, test: assertion.fullName, status: assertion.status, duration_ms: assertion.duration })),
    };
    const proofPath = path.join(evidence, `${id}.json`);
    const payload = JSON.stringify(proof, null, 2) + '\n';
    fs.writeFileSync(path.join(root, proofPath), payload);
    proofs[id] = { path: proofPath, sha256: sha256(payload), run_id: runId };
  }
  return { evidence, proofs };
}
