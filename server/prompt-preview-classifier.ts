import weights from './prompt-preview-weights.json';

const coefficients = Buffer.from(weights.weights, 'base64');

/** A bounded lexical margin. The fitted decision threshold is not a probability. */
export function hasLearnedPromptSignal(text: string): boolean {
  if (Buffer.byteLength(text) > 480) return false;
  const normalized = text.normalize('NFKC').toLowerCase().trim().replace(/\s+/gu, ' ');
  const bytes = Buffer.from(normalized);
  const features = new Set<number>();
  for (const width of [3, 4]) {
    for (let offset = 0; offset + width <= bytes.length; offset++) {
      let hash = 2166136261;
      for (let index = offset; index < offset + width; index++) hash = Math.imul(hash ^ bytes[index], 16777619);
      features.add((hash ^ (hash >>> 16)) & (weights.feature_count - 1));
    }
  }
  if (!features.size) return false;
  let sum = 0;
  for (const index of features) sum += coefficients.readInt16LE(index * 2);
  return weights.intercept + sum / (weights.weight_scale * Math.sqrt(features.size)) >= weights.margin;
}
