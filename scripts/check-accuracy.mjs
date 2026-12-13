#!/usr/bin/env node
/**
 * AURELION Phase 4 CI Accuracy Regression Gate
 * Fails with exit 1 if corpus precision or recall drops below 0.95 or if
 * any TIER_3 unsupported artifact erroneously returns 'clean'.
 *
 * Run: npx tsx scripts/check-accuracy.mjs
 */

import { evaluateFullAccuracyCorpus } from "../server/accuracy.ts";

const report = evaluateFullAccuracyCorpus({ minPrecision: 0.95, minRecall: 0.95 });

console.log(
  JSON.stringify(
    {
      status: report.regression_gate.passed ? "PASS" : "FAIL",
      total_fixtures: report.total_fixtures,
      tier3_honesty_passed: report.tier3_unsupported_honesty_passed,
      combined: {
        precision: report.combined.precision,
        recall: report.combined.recall,
        f1: report.combined.f1,
        fpr: report.combined.false_positive_rate,
        precision_ci95: report.combined.precision_ci95,
        recall_ci95: report.combined.recall_ci95,
        fp: report.combined.false_positive_fixtures,
        fn: report.combined.false_negative_fixtures,
      },
      detector_count: report.per_detector.length,
      regression_gate: report.regression_gate,
    },
    null,
    2,
  ),
);

if (!report.regression_gate.passed) {
  process.exit(1);
}
