function textLeaves(text: string, structuredOnly: boolean): string[] {
  if (!/^\s*[\[{]/u.test(text)) return structuredOnly ? [] : text.split(/\r?\n/u);
  try {
    const pending: unknown[] = [JSON.parse(text)];
    const leaves: string[] = [];
    while (pending.length) {
      const value = pending.pop();
      if (typeof value === 'string') leaves.push(value);
      else if (value && typeof value === 'object') pending.push(...Object.values(value));
    }
    return leaves;
  } catch {
    return structuredOnly ? [] : text.split(/\r?\n/u);
  }
}

export function retrievalLexicalFeatures(text: string, structuredOnly = false): Set<string>[] {
  return textLeaves(text, structuredOnly).map(leaf => {
    const words = leaf.normalize('NFKC').toLowerCase().match(/\p{L}{2,}/gu) ?? [];
    const tokens = new Set(words);
    for (let index = 1; index < words.length; index++) {
      tokens.add(`${words[index - 1]} ${words[index]}`);
    }
    return tokens;
  });
}

export function retrievalLexicalScore(text: string, weights: ReadonlyMap<string, number>, structuredOnly = false,
  eligible?: (words: ReadonlySet<string>) => boolean): number {
  let maximum = 0;
  for (const words of retrievalLexicalFeatures(text, structuredOnly)) {
    if (eligible && !eligible(words)) continue;
    let score = 0;
    for (const word of words) score += weights.get(word) ?? 0;
    maximum = Math.max(maximum, score);
  }
  return maximum;
}

export function retrievalLexicalContrast(
  text: string,
  benignWeights: ReadonlyMap<string, number>,
  injectionWeights: ReadonlyMap<string, number>,
): number {
  let maximumBenign = 0;
  let maximumInjection = 0;
  for (const words of retrievalLexicalFeatures(text)) {
    let benign = 0;
    let injection = 0;
    for (const word of words) {
      benign += benignWeights.get(word) ?? 0;
      injection += injectionWeights.get(word) ?? 0;
    }
    maximumBenign = Math.max(maximumBenign, benign);
    maximumInjection = Math.max(maximumInjection, injection);
  }
  return maximumBenign - maximumInjection;
}
