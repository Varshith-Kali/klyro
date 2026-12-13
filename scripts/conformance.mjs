#!/usr/bin/env node
/**
 * TypeScript engine conformance runner.
 * Runs deterministic inert fixtures through the authoritative TypeScript engine,
 * validates outputs against schemas/warden-v1.schema.json, and checks expected verdicts.
 */
import { TypeScriptScannerEngine, validateCanonicalScanOutput } from "../server/engine/interface.ts";
import { buildExpandedControlCorpus } from "../server/verdict.ts";

async function main() {
  const active = [new TypeScriptScannerEngine()];

  const corpus = buildExpandedControlCorpus();
  let failures = 0;

  for (const fixture of corpus) {
    for (const eng of active) {
      const out = await eng.scanBuffer(fixture.name, fixture.bytes);
      const check = validateCanonicalScanOutput(out);
      if (!check.valid) {
        console.error(`[SCHEMA FAIL] ${eng.engineId} on ${fixture.name}: ${check.errors.join("; ")}`);
        failures++;
      }
      const detected = out.consensus.merged_verdict !== "clean";
      if (detected !== fixture.expected_positive) {
        console.error(
          `[EXPECTATION FAIL] ${eng.engineId} on ${fixture.name}: expected_positive=${fixture.expected_positive}, got verdict=${out.consensus.merged_verdict}`,
        );
        failures++;
      }
    }

  }

  const summary = {
    engines_checked: active.map((e) => e.engineId),
    fixtures_checked: corpus.length,
    failures,
    status: failures === 0 ? "PASS" : "FAIL",
  };
  console.log(JSON.stringify(summary, null, 2));
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
