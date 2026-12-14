import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
execFileSync(process.execPath, ['scripts/claims-check.mjs'], { cwd: root, stdio: 'inherit' });
const registry = JSON.parse(fs.readFileSync(path.join(root, 'claims/claims.json'), 'utf8'));
const cell = (value) => String(value ?? '').replaceAll('|', '\\|').replaceAll('\n', ' ').replaceAll('npm run ', 'bun run ');
const rows = registry.claims.map((claim) => `| [CLAIM:${cell(claim.id)}] | ${cell(claim.execution_env)} / ${cell(claim.data_label)} | ${cell(claim.statement)} | ${cell(JSON.stringify(claim.expected_value))} | ${cell(claim.status)} | ${cell(claim.evidence_file)} |`);
const content = [
  '# Historical verified claim reference',
  '',
  'Generated from the checked claim registry. These historical cloud measurements are not current Windows release acceptance. See [STATUS.md](STATUS.md) for current results and limitations.',
  '',
  '| Claim | Environment / input | Measurement | Recorded value | Status | Evidence |',
  '|---|---|---|---|---|---|',
  ...rows,
  '',
].join('\n');
fs.writeFileSync(path.join(root, 'PERF_BASELINE.md'), content);
console.log(JSON.stringify({ status: 'GENERATED', output: 'PERF_BASELINE.md', claims: rows.length }));
