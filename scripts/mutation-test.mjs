#!/usr/bin/env node
/**
 * Phase 5 — Targeted Source-Level Mutation Testing Gate
 *
 * Applies real deterministic source mutations to critical security & cryptographic
 * modules (`server/verdict.ts` and `server/lattice/codec.ts`), runs focused Vitest
 * suites to verify each mutant is KILLED, guarantees exact byte-for-byte source
 * restoration via SHA-256 check in `finally`, and writes `evidence/cloud-runs/mutation-report.json`.
 *
 * Fails if mutation kill rate < 85% or if any mutant fails to apply cleanly.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";

const ROOT = process.cwd();

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

const MUTANTS = [
  {
    id: "MUT-VERDICT-01",
    file: "server/verdict.ts",
    description: "Zero executed scanners silently returns clean instead of unknown",
    search: 'merged_verdict: "unknown",',
    replace: 'merged_verdict: "clean",',
    testFile: "src/tests/verdict_triage_policy.test.ts",
  },
  {
    id: "MUT-VERDICT-02",
    file: "server/verdict.ts",
    description: "Scanner disagreement bypasses review gate and auto-marks malicious",
    search: '  if (disagreement) {\n    merged_verdict = "review";',
    replace: '  if (disagreement) {\n    merged_verdict = "malicious";',
    testFile: "src/tests/verdict_triage_policy.test.ts",
  },
  {
    id: "MUT-VERDICT-03",
    file: "server/verdict.ts",
    description: "Unresolved malicious tool flag promoted to malicious without dangerous-call evidence",
    search: '  } else if (hasMalicious) {\n    merged_verdict = "review";',
    replace: '  } else if (hasMalicious) {\n    merged_verdict = "malicious";',
    testFile: "src/tests/verdict_triage_policy.test.ts",
  },
  {
    id: "MUT-VERDICT-04",
    file: "server/verdict.ts",
    description: "SafeTensors overlapping tensor data_offsets aliasing check disabled",
    search: "if (curr.start < prev.end) {",
    replace: "if (false && curr.start < prev.end) {",
    testFile: "src/tests/verdict_triage_policy.test.ts",
  },
  {
    id: "MUT-CODEC-01",
    file: "server/lattice/codec.ts",
    description: "Skip Zstd dictionary SHA-256 prefix verification during frame decompression",
    search: "  if (actualDictPrefix !== expectedDictPrefix) {",
    replace: "  if (false && actualDictPrefix !== expectedDictPrefix) {",
    testFile: "src/tests/graph_audit.test.ts",
  },
  {
    id: "MUT-CODEC-02",
    file: "server/lattice/codec.ts",
    description: "Skip decompressed length integrity check against frame header",
    search: "  if (decompressed.length !== expectedRawLen) {",
    replace: "  if (false && decompressed.length !== expectedRawLen) {",
    testFile: "src/tests/graph_audit.test.ts",
  },
  {
    id: "MUT-CODEC-03",
    file: "server/lattice/codec.ts",
    description: "Omit node.meta from canonicalNodeHash (silent metadata tamper hole)",
    search: "    meta: node.meta || {},",
    replace: "    meta: {},",
    testFile: "src/tests/graph_audit.test.ts",
  },
  {
    id: "MUT-CODEC-04",
    file: "server/lattice/codec.ts",
    description: "Ignore sibling left/right ordering in verifyNodeMerkleProof",
    search: 'acc = sib.position === "left" ? sha256Hex(`${sib.hash}:${acc}`) : sha256Hex(`${acc}:${sib.hash}`);',
    replace: 'acc = sha256Hex(`${acc}:${sib.hash}`);',
    testFile: "src/tests/graph_audit.test.ts",
  },
];

function runVitest(testFile) {
  const started = Date.now();
  try {
    execFileSync(
      process.execPath,
      [path.join(ROOT, "node_modules", "vitest", "vitest.mjs"), "run", testFile],
      { cwd: ROOT, stdio: "pipe", timeout: 45_000 },
    );
    return { passed: true, duration_ms: Date.now() - started };
  } catch {
    return { passed: false, duration_ms: Date.now() - started };
  }
}

function main() {
  const results = [];
  let killed = 0;

  for (const m of MUTANTS) {
    const absPath = path.join(ROOT, m.file);
    const original = fs.readFileSync(absPath, "utf8");
    const originalHash = sha256(original);

    if (!original.includes(m.search)) {
      throw new Error(`Mutant ${m.id} search snippet not found in ${m.file}`);
    }

    const mutated = original.replace(m.search, m.replace);
    if (mutated === original) {
      throw new Error(`Mutant ${m.id} produced identical file`);
    }

    let outcome;
    try {
      fs.writeFileSync(absPath, mutated, "utf8");
      const run = runVitest(m.testFile);
      const isKilled = !run.passed;
      if (isKilled) killed++;
      outcome = {
        id: m.id,
        file: m.file,
        description: m.description,
        test_file: m.testFile,
        status: isKilled ? "KILLED" : "SURVIVED",
        duration_ms: run.duration_ms,
      };
    } finally {
      fs.writeFileSync(absPath, original, "utf8");
      const restoredHash = sha256(fs.readFileSync(absPath, "utf8"));
      if (restoredHash !== originalHash) {
        throw new Error(`CRITICAL: Failed to restore ${m.file} byte-for-byte after ${m.id}`);
      }
    }
    results.push(outcome);
  }

  const total = MUTANTS.length;
  const killRatePct = Math.round((killed / total) * 10000) / 100;
  const thresholdPct = 85;
  const passed = killRatePct >= thresholdPct;

  const report = {
    run_location: getRunLocation(),
    data_label: "REAL_TOOL",
    checked_at: new Date().toISOString(),
    total_mutants: total,
    killed,
    survived: total - killed,
    mutation_score_pct: killRatePct,
    threshold_pct: thresholdPct,
    passed,
    mutants: results,
  };

  const outDir = getEvidenceOutputDirectory(ROOT);
  fs.writeFileSync(path.join(outDir, "mutation-report.json"), JSON.stringify(report, null, 2), "utf8");
  console.log(JSON.stringify(report, null, 2));
  if (!passed) process.exit(1);
}

main();
