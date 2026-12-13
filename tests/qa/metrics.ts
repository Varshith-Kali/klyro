import crypto from "node:crypto";

export type GroundTruthLabel = "malicious" | "benign" | "ambiguous";
export type PredictedDecision = "positive" | "negative" | "unknown" | "unsupported";

export interface EvalRecord {
  id: string;
  label: GroundTruthLabel;
  predicted: PredictedDecision;
  technique_class?: string;
  format?: string;
  detail?: string;
}

export interface WilsonInterval {
  rate: number;
  ci95_low: number;
  ci95_high: number;
}

export interface BinaryEvalSummary {
  total: number;
  resolved_total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  unknown_count: number;
  unsupported_count: number;
  ambiguous_count: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  fnr: number;
  specificity: number;
  accuracy_secondary: number;
  precision_ci95: [number, number];
  recall_ci95: [number, number];
  realistic_ppv_10pct: number;
  false_positives: string[];
  false_negatives: string[];
  unknown_ids: string[];
}

export interface QaMeasured<T> {
  state: "measured" | "tool_unavailable" | "unverified_local";
  value?: T;
  source_tool: string;
  tool_version: string;
  timestamp: string;
  command_hash: string;
  reason?: string;
}

export function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

export function wilsonCi95(successes: number, trials: number): WilsonInterval {
  if (trials <= 0) {
    return { rate: 0, ci95_low: 0, ci95_high: 0 };
  }
  const z = 1.959963984540054;
  const p = successes / trials;
  const z2 = z * z;
  const denom = 1 + z2 / trials;
  const center = p + z2 / (2 * trials);
  const margin = z * Math.sqrt((p * (1 - p)) / trials + z2 / (4 * trials * trials));
  return {
    rate: round4(p),
    ci95_low: round4(Math.max(0, (center - margin) / denom)),
    ci95_high: round4(Math.min(1, (center + margin) / denom)),
  };
}

export function computeBinaryMetrics(records: EvalRecord[], prevalence = 0.1): BinaryEvalSummary {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let unknownCount = 0;
  let unsupportedCount = 0;
  let ambiguousCount = 0;
  const falsePositives: string[] = [];
  const falseNegatives: string[] = [];
  const unknownIds: string[] = [];

  for (const r of records) {
    if (r.label === "ambiguous") {
      ambiguousCount++;
      continue;
    }
    if (r.predicted === "unsupported") {
      unsupportedCount++;
      unknownIds.push(r.id);
      continue;
    }
    if (r.predicted === "unknown") {
      unknownCount++;
      unknownIds.push(r.id);
      continue;
    }
    if (r.label === "malicious") {
      if (r.predicted === "positive") tp++;
      else {
        fn++;
        falseNegatives.push(r.id);
      }
    } else {
      if (r.predicted === "positive") {
        fp++;
        falsePositives.push(r.id);
      } else {
        tn++;
      }
    }
  }

  const resolvedTotal = tp + fp + tn + fn;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = tp + fn > 0 ? fn / (tp + fn) : 0;
  const specificity = fp + tn > 0 ? tn / (fp + tn) : 1;
  const accuracy = resolvedTotal > 0 ? (tp + tn) / resolvedTotal : 0;

  const pCi = wilsonCi95(tp, tp + fp);
  const rCi = wilsonCi95(tp, tp + fn);

  const ppvDenom = recall * prevalence + fpr * (1 - prevalence);
  const realisticPpv = ppvDenom > 0 ? (recall * prevalence) / ppvDenom : 0;

  return {
    total: records.length,
    resolved_total: resolvedTotal,
    tp,
    fp,
    tn,
    fn,
    unknown_count: unknownCount,
    unsupported_count: unsupportedCount,
    ambiguous_count: ambiguousCount,
    precision: round4(precision),
    recall: round4(recall),
    f1: round4(f1),
    fpr: round4(fpr),
    fnr: round4(fnr),
    specificity: round4(specificity),
    accuracy_secondary: round4(accuracy),
    precision_ci95: [pCi.ci95_low, pCi.ci95_high],
    recall_ci95: [rCi.ci95_low, rCi.ci95_high],
    realistic_ppv_10pct: round4(realisticPpv),
    false_positives: falsePositives,
    false_negatives: falseNegatives,
    unknown_ids: unknownIds,
  };
}

export function computePerClassMetrics(records: EvalRecord[]): Record<string, BinaryEvalSummary> {
  const byClass = new Map<string, EvalRecord[]>();
  for (const r of records) {
    const key = r.technique_class || "general";
    const list = byClass.get(key) || [];
    list.push(r);
    byClass.set(key, list);
  }
  const out: Record<string, BinaryEvalSummary> = {};
  for (const [k, list] of Array.from(byClass.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    out[k] = computeBinaryMetrics(list);
  }
  return out;
}

export function deterministicPrng(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let x = Math.imul(t ^ (t >>> 15), 1 | t);
    x ^= x + Math.imul(x ^ (x >>> 7), 61 | x);
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

export function computeManifestSha256(
  entries: Array<{ id: string; label: string; content_sha256: string }>,
): string {
  const canonical = [...entries]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((e) => `${e.id}|${e.label}|${e.content_sha256}`)
    .join("\n");
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export function makeQaMeasured<T>(
  value: T,
  sourceTool: string,
  toolVersion: string,
  commandSpec: string,
): QaMeasured<T> {
  return {
    state: "measured",
    value,
    source_tool: sourceTool,
    tool_version: toolVersion,
    timestamp: new Date().toISOString(),
    command_hash: crypto.createHash("sha256").update(commandSpec).digest("hex"),
  };
}
