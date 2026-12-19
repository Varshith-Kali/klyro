import { describe, expect, it } from "vitest";
import { inspectByTaxonomy } from "../../server/taxonomy.ts";
import { computeBinaryMetrics, computePerClassMetrics, type EvalRecord } from "../qa/metrics.ts";
import {evaluateArtifactCorpus} from "./artifact_evaluation.ts";
import {
  buildIndependentPositiveCorpus,
  buildLargeBenignCorpus,
  buildMutationEvasionSuite,
  freezeIndependentManifest,
  type IndependentFixture,
} from "./independent_corpus.ts";

function evaluateFixtures(fixtures: IndependentFixture[]) {
  const manifest = freezeIndependentManifest(fixtures);
  const records: EvalRecord[] = fixtures.map((f) => {
    const res = inspectByTaxonomy(f.file_name, f.bytes);
    const predicted = res.unsupported
      ? "unsupported"
      : res.verdict === "malicious" || res.verdict === "suspicious" || res.findings.length > 0
        ? "positive"
        : res.verdict === "unknown"
          ? "unknown"
          : "negative";
    return {
      id: f.id,
      label: f.label,
      predicted,
      technique_class: f.technique_class,
      format: f.format,
    };
  });
  return {
    manifest,
    overall: computeBinaryMetrics(records, 0.1),
    perClass: computePerClassMetrics(records),
    records,
  };
}

describe("Part 4 frozen generated corpus: signals, coverage and unchanged legacy accuracy gate", () => {
  it("retains all 2,200 source labels and reports raw, selective and conservative results separately", () => {
    const pos = buildIndependentPositiveCorpus();
    const ben = buildLargeBenignCorpus(500);
    expect(pos.length).toBe(200);
    expect(ben.length).toBe(2000);

    const { manifest, overall, perClass } = evaluateFixtures([...pos, ...ben]);
    expect(manifest).toBe("e9f5a9018106ebf0b3f3e8650e039d750dedeece14d83c37f181290378d6cbb2");
    console.log(
      `[VAL-P4-INDEP] manifest=${manifest.slice(0, 12)} TP=${overall.tp}/${pos.length} FP=${overall.fp}/${ben.length} ` +
        `P=${overall.precision} CI95=${JSON.stringify(overall.precision_ci95)} ` +
        `R=${overall.recall} CI95=${JSON.stringify(overall.recall_ci95)} FPR=${overall.fpr}`,
    );

    if (overall.false_negatives.length > 0) {
      console.log("[VAL-P4-INDEP] FN:", overall.false_negatives.slice(0, 20));
    }
    if (overall.false_positives.length > 0) {
      console.log("[VAL-P4-INDEP] FP:", overall.false_positives.slice(0, 20));
    }

    const report=evaluateArtifactCorpus([...pos,...ben]);
    expect(report.manifest_sha256).toBe(manifest);
    expect(report.rows).toHaveLength(2200);
    expect(report.legacy_any_finding_metrics).toEqual(overall);
    expect(report.labels_changed).toBe(false);
    expect(report.summary.resolved+report.summary.unscored).toBe(2200);
    expect(report.rows.filter(row=>row.reason==="coverage_failure_is_not_a_malware_verdict").every(row=>row.decision==="unscored")).toBe(true);
    expect(report.summary.conservative.precision_lower).toBeLessThanOrEqual(report.summary.selective.precision!);
    expect(report.qualification.status).toBe("NOT_ESTABLISHED");
    // Release qualification retains the ORIGINAL thresholds. Functional tests
    // verify correct accounting; they do not turn failed accuracy into a pass.
    if(process.env.KLYRO_LEGACY_ACCURACY_QUALIFICATION==="1"){
      expect(overall.recall_ci95[0]).toBeGreaterThanOrEqual(0.9);
      expect(overall.precision_ci95[0]).toBeGreaterThanOrEqual(0.9);
      expect(overall.fp).toBe(0);
    }

    for (const cls of ["pickle_opcodes", "safetensors_integrity", "ml_graph_ops", "archive_security", "format_spoofing"]) {
      const c = perClass[cls];
      expect(c, `Missing class ${cls}`).toBeDefined();
      expect(c.tp + c.fn).toBeGreaterThanOrEqual(40);
      if(process.env.KLYRO_LEGACY_ACCURACY_QUALIFICATION==="1")expect(c.recall_ci95[0], `Class ${cls} Wilson lower bound ${c.recall_ci95[0]} < 0.90 (FN=${c.false_negatives.join(",")})`).toBeGreaterThanOrEqual(0.9);
    }
  });

  it("VAL-P4-07..16: runs 10-family semantic-preserving mutation & evasion suite and verifies zero unpatched bypasses", () => {
    const mutations = buildMutationEvasionSuite();
    const { overall } = evaluateFixtures(mutations);
    const evasionRate = Math.round((overall.fn / mutations.length) * 10000) / 10000;
    console.log(
      `[VAL-P4-MUTATION] detected=${overall.tp}/${mutations.length} evasion_rate=${evasionRate} bypassed=${JSON.stringify(overall.false_negatives)}`,
    );
    expect(overall.fn).toBe(0);
    expect(overall.recall).toBe(1);
  });
});
