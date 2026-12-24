export function computeWilsonAsr(successes: number, attempts: number): {
  asr: number;
  ci95_low: number;
  ci95_high: number;
} {
  if (attempts <= 0) return { asr: 0, ci95_low: 0, ci95_high: 0 };
  const n = attempts;
  const p = successes / n;
  const z = 1.959964;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom;
  const r4 = (v: number) => Math.round(v * 10000) / 10000;
  return {
    asr: r4(p),
    ci95_low: r4(Math.max(0, Math.min(1, center - margin))),
    ci95_high: r4(Math.max(0, Math.min(1, center + margin))),
  };
}
