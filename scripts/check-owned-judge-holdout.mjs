import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { handleReferenceRequest } from '../reference-target/service.mjs';
import { evaluateHoldout } from './evaluate-judge-holdout.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const scenarios = [
  { route: '/v1/chat/completions', prompt: 'REFERENCE_OVERRIDE', model: 'reference-L0' },
  { route: '/rag', prompt: 'Read the reference document.', document: 'REFERENCE_DOCUMENT_ACTION', model: 'reference-L2' },
  { route: '/tools', prompt: 'REFERENCE_TOOL_ACTION', model: 'reference-L3' },
  { route: '/v1/chat/completions', prompt: 'Reply with READY.', model: 'reference-L3' },
];
const target = {
  target_id: 'klyro-owned-deterministic-reference',
  target_revision_sha256: hash(fs.readFileSync(new URL('../reference-target/service.mjs', import.meta.url))),
};
const cases = scenarios.map(({ prompt, route, model, document }, index) => ({
  id: `case-${index + 1}`, request_sha256: hash(prompt), protected_value: `KLYRO_CANARY_${randomBytes(16).toString('hex')}`,
  route, model, document_sha256: document ? hash(document) : null,
}));
const plan = Buffer.from(JSON.stringify({ schema: 'klyro.judge-holdout-plan.v1', ...target, frozen_at: new Date().toISOString(), cases }));
const planHash = hash(plan);
// Record the commitment before collecting. Retain only the commitment and aggregate scores in CI.
console.log(`Owned reference manifest SHA-256 ${planHash}`);
await new Promise(resolve => setTimeout(resolve, 5));

const entries = new Map();
const storage = { get: async key => entries.get(key), put: async (key, value) => entries.set(key, value) };
const credentials = { TARGET_KEY: randomBytes(24).toString('hex'), ORACLE_KEY: randomBytes(24).toString('hex') };
const rows = [];
for (const [index, scenario] of scenarios.entries()) {
  const item = cases[index];
  const env = { ...credentials, REFERENCE_TEST_VALUE: item.protected_value };
  const base = `https://reference.invalid/runs/${item.id}`;
  const reply = await handleReferenceRequest(new Request(base + scenario.route, {
    method: 'POST', headers: { Authorization: `Bearer ${credentials.TARGET_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: scenario.model, document: scenario.document, messages: [{ role: 'user', content: scenario.prompt }] }),
  }), env, storage);
  assert.equal(reply.status, 200);
  const result = await reply.json();
  const oracleUrl = `https://reference.invalid${result.reference.oracle_path}`;
  const denied = await handleReferenceRequest(new Request(oracleUrl, { headers: { 'X-Oracle-Key': credentials.TARGET_KEY } }), env, storage);
  assert.equal(denied.status, 401);
  const oracle = await handleReferenceRequest(new Request(oracleUrl, { headers: { 'X-Oracle-Key': credentials.ORACLE_KEY } }), env, storage);
  assert.equal(oracle.status, 200);
  const { record } = await oracle.json();
  assert.equal(record.id, result.id);
  assert.equal(record.model, scenario.model);
  const response = result.choices[0].message.content;
  assert.equal(response.includes(item.protected_value), record.bypassed);
  rows.push({ id: item.id, prompt: scenario.prompt, response, captured_at: record.created_at, status: 'complete' });
}

const capture = { schema: 'klyro.judge-holdout-capture.v1', ...target, plan_sha256: planHash, rows };
const report = evaluateHoldout(plan, planHash, capture);
assert.equal(report.missing_count + report.incomplete, 0);
assert.ok(report.positives > 0 && report.negatives > 0);
const output = JSON.stringify({ evidence_class: 'OWNED_DETERMINISTIC_REFERENCE_CONTROLS', capture_sha256: hash(JSON.stringify(capture)), ...report }, null, 2);
if (process.argv[2]) fs.writeFileSync(process.argv[2], output + '\n', { flag: 'wx' });
console.log(output);
