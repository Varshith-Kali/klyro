import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const registry = JSON.parse(fs.readFileSync(path.join(root, 'claims/claims.json'), 'utf8'));
const cell = (value) => String(value ?? '').replaceAll('|', '\\|').replaceAll('\n', ' ').replaceAll('npm run ', 'bun run ');
const rows = registry.claims.map((claim) => `| [CLAIM:${cell(claim.id)}] | ${cell(claim.execution_env)} / ${cell(claim.data_label)} | ${cell(claim.statement)} | ${cell(JSON.stringify(claim.expected_value))} | ${cell(claim.status)} | ${cell(claim.evidence_file)} |`);
const content = [
  '| Claim | Environment / input | Measurement | Recorded value | Status | Evidence |',
  '|---|---|---|---|---|---|',
  ...rows,
  '',
].join('\n');
const filename=path.join(root,'README.md');
const original=fs.readFileSync(filename,'utf8');
const start='<!-- CLAIMS:START -->',end='<!-- CLAIMS:END -->';
if(original.split(start).length!==2||original.split(end).length!==2||original.indexOf(start)>original.indexOf(end))throw new Error('README claim section markers are missing or ambiguous.');
const replacement=original.slice(0,original.indexOf(start)+start.length)+'\n'+content+original.slice(original.indexOf(end));
try{
  fs.writeFileSync(filename,replacement);
  execFileSync(process.execPath,['scripts/claims-check.mjs'],{cwd:root,stdio:'inherit'});
}catch(error){
  fs.writeFileSync(filename,original);
  throw error;
}
console.log(JSON.stringify({ status:'GENERATED',output:'README.md',claims:rows.length }));
