import {profiles,engineReadiness} from './release-profiles.mjs';
import {qualify} from './independent-accuracy.mjs';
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
  'CAP-REFERENCE-TARGET': ['src/tests/target_kit.test.ts', [
    'starts the deployable reference target over loopback and preserves benign oracle evidence across restart',
  ]],
  'CAP-NO-MODEL-LOAD': ['tests/qa/no_model_load_guard.test.ts', [
    'blocks pickle global resolution and model-runtime imports at runtime',
  ]],
};

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const postgresCheck = ['src/tests/postgres_and_sqlite_queue.test.ts', [
  'passes migrations up/down/up and full FOR UPDATE SKIP LOCKED parity suite on real PostgreSQL 15',
]];

export function exerciseRuntimeCapabilities(root, { extended = false } = {}) {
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
    'server', 'shared', 'src', 'tests', 'tools', 'scripts', 'reference-target', 'package.json', 'bun.lock', 'capabilities.json', 'vite.config.ts'],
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
  function record(id, observations, sourceHashes, rawEvidence) {
    const proof = {
      run_id: runId, revision, capability_id: id, status: 'PASS', scope: 'RUNTIME_CAPABILITY',
      source_clean: sourceClean, runtime: { platform: process.platform, node: process.version },
      raw_test_report_sha256: sha256(rawEvidence), test_sources_sha256: sourceHashes, observations,
    };
    const proofPath = path.join(evidence, `${id}.json`);
    const payload = JSON.stringify(proof, null, 2) + '\n';
    fs.writeFileSync(path.join(root, proofPath), payload);
    proofs[id] = { path: proofPath, sha256: sha256(payload), run_id: runId };
  }

  const blockers = {};
  const { judge, blockers: accuracyBlockers } = qualify(root);
  if (judge.status !== 'PASS') {
    blockers['CAP-REDTEAM-JUDGE'] = accuracyBlockers.filter(message => message.startsWith('judge:'));
  }
  if (judge.status === 'PASS') {
    const verifier = 'scripts/independent-accuracy.mjs';
    record('CAP-REDTEAM-JUDGE', [judge], { [verifier]: sha256(fs.readFileSync(path.join(root, verifier))) },
      fs.readFileSync(path.join(root, 'config/qualification/judge.json')));
  }
  for (const [id, requirements] of contracts) {
    const observations = requirements.flatMap(([file, titles]) => {
      const suites = report.testResults.filter(candidate => path.relative(root, candidate.name).split(path.sep).join('/') === file);
      return titles.map(title => ({file, matches: suites.length === 1 ? suites[0].assertionResults.filter(assertion => assertion.title === title) : []}));
    });
    if (!observations.every(({matches}) => matches.length === 1 && matches[0].status === 'passed')) continue;
    record(id, observations.map(({file, matches: [assertion]}) => ({ file, test: assertion.fullName, status: assertion.status, duration_ms: assertion.duration })),
      Object.fromEntries(requirements.map(([file]) => [file, sha256(fs.readFileSync(path.join(root, file)))])), bytes);
  }
  const routeCoverage = extended ? exerciseBrowserAndDoctor(root, directory, record, blockers) : null;
  return { evidence, proofs, routeCoverage, blockers };
}

function exerciseBrowserAndDoctor(root, directory, record, blockers) {
  const run = (script, args, timeout, env = process.env) => {
    const result = spawnSync(process.execPath, ['--import', 'tsx', script, ...args], {
      cwd: root, env, encoding: 'utf8', timeout, maxBuffer: 8 * 1024 * 1024, windowsHide: true,
    });
    fs.writeFileSync(path.join(directory, `${path.basename(script, '.mjs')}.log`), `${result.stdout || ''}\n${result.stderr || ''}\n${result.error?.message || ''}`);
    return result;
  };
  const accept = (id, source, reportPath, validate) => {
    if (!fs.existsSync(reportPath)) return;
    const bytes = fs.readFileSync(reportPath);
    const observations = validate(JSON.parse(bytes.toString('utf8')));
    if (!observations) return;
    fs.copyFileSync(reportPath, path.join(directory, `${id}-report.json`));
    record(id, [observations], { [source]: sha256(fs.readFileSync(path.join(root, source))) }, bytes);
  };
  const doctor = 'scripts/doctor-native.mjs';
  const doctorReport = path.join(directory, 'native-doctor.json');
  const doctorRun = run(doctor, [`--out=${doctorReport}`], 90_000);
  const doctorIssues = [];
  if (doctorRun.status !== 0) doctorIssues.push('Doctor process: ' + (doctorRun.error?.code ?? doctorRun.signal ?? 'exit ' + doctorRun.status));
  if (!fs.existsSync(doctorReport)) doctorIssues.push('Doctor report unavailable');
  if (fs.existsSync(doctorReport)) {
    const {checks,fail_count} = JSON.parse(fs.readFileSync(doctorReport, 'utf8'));
    const health = Object.fromEntries(Object.keys(profiles).map(name => [name, engineReadiness(checks, name)]));
    for (const kind of ['missing','failed','unexpected']) {
      if (health.full[kind].length) doctorIssues.push(kind + ': ' + health.full[kind].join(', '));
    }
    for (const check of checks.filter(row => row.category !== 'engine' && row.status === 'FAIL')) {
      doctorIssues.push('failed: ' + check.id);
    }
    fs.writeFileSync(path.join(directory, 'profile-health.json'), JSON.stringify({
      scope: 'ENGINE_HEALTH_ONLY', production_clearance: false, fail_count, health,
    }, null, 2));
  }
  if (doctorIssues.length) blockers['CAP-DOCTOR'] = doctorIssues;
  if (!doctorIssues.length && doctorRun.status === 0) {
    accept('CAP-DOCTOR', doctor, doctorReport, ({checks, overall_status, fail_count}) => {
      const engines = checks.filter(check => check.category === 'engine');
      if (fail_count !== 0 || !engineReadiness(checks, 'full').passed) return null;
      return { overall_status, engines: engines.map(({id, status, value}) => ({id, status, value})), warnings: checks.filter(check => check.status === 'WARN').map(check => check.id) };
    });
  }

  const browser = run('scripts/test-instance.mjs', ['--suite=none', `--credential-slot=q-${randomUUID().slice(0, 8)}`, '--ui-audit', '--ui-scope-preview', '--ui-saved-scans', '--observe-api-routes',
    '--hub-unified=google/bert_uncased_L-2_H-128_A-2@30b0a37ccaaa32f332884b96992754e246e48c5f'], 480_000,
    { ...process.env, KLYRO_GUARDRAILS: 'true' });
  const summary = browser.stdout?.match(/ SUMMARY=(\{[^\r\n]+\})/);
  if (browser.status !== 0 || !summary) return;
  const result = JSON.parse(summary[1]);
  const transcript = result.evidence?.replaceAll('\\', '/');
  if (result.status !== 'PASS' || !/^evidence\/runs\/[\w-]+\/test-instance\/instance\.raw\.txt$/.test(transcript)) return;
  const browserDir = path.dirname(path.join(root, transcript));
  accept('CAP-UI-A11Y', 'scripts/run-ui-audit.mjs', path.join(browserDir, 'ui-audit.json'), report => {
    const layouts = new Set(report.screens.map(screen => `${screen.theme}/${screen.viewport}`));
    if (report.page_errors.length || report.screens.length !== 60 || layouts.size !== 6 || report.screens.some(screen => screen.overflow_x || screen.axe.violations.length) || !report.bootstrap_checks?.length) return null;
    return { screens: report.screens.length, layouts: [...layouts], page_errors: 0, overflow: 0, axe_violations: 0, bootstrap_checks: report.bootstrap_checks };
  });
  accept('CAP-UI-SCAN', 'scripts/check-scope-preview-ui.mjs', path.join(browserDir, 'scope-preview-ui.json'), report => {
    if (report.errors.length || !report.tasks.length || report.tasks.some(task => task.status !== 'PASS')) return null;
    return { model: report.target, tasks: report.tasks.map(task => task.task), inference_calls: report.inference_calls };
  });
  accept('CAP-UI-EVIDENCE', 'scripts/check-saved-scan-ui.mjs', path.join(browserDir, 'saved-scan-ui.json'), report => {
    if (report.errors.length || !report.observations.length || report.observations.some(observation => !observation.evidence_chain_verified || !observation.signature_verified)) return null;
    return { scans: report.observations.map(({scan_id, target, components}) => ({scan_id, target, components})), signed_export_verified: true, evidence_chain_verified: true };
  });
  const routeReport = path.join(browserDir, 'api-route-observations.json');
  if (!fs.existsSync(routeReport)) return null;
  const bytes = fs.readFileSync(routeReport);
  const observations = JSON.parse(bytes.toString('utf8'));
  const required = [
    'POST /api/auth/claim', 'GET /api/auth/status', 'POST /api/hub/plan',
    'POST /api/hub/assessments', 'GET /api/hub/assessments/:id',
    'GET /api/scans', 'GET /api/scans/:id', 'GET /api/scans/:id/bundle',
    'GET /api/providers/workspace', 'POST /api/redteam/probe-plan',
    'GET /api/guardrails/status', 'GET /api/guardrails/library',
  ];
  const succeeded = new Set(observations.filter(({ status, count }) => status >= 200 && status < 300 && count > 0)
    .map(({ method, template }) => `${method} ${template}`));
  const coverage = {
    scope: 'CORE_BROWSER_AND_API_ROUTES', required, observed: [...succeeded].sort(),
    missing: required.filter(route => !succeeded.has(route)), sha256: sha256(bytes),
  };
  fs.copyFileSync(routeReport, path.join(directory, 'api-route-observations.json'));
  fs.writeFileSync(path.join(directory, 'api-route-coverage.json'), JSON.stringify(coverage, null, 2) + '\n');
  return coverage;
}
