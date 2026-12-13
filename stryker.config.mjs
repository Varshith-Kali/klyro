/** @type {import('@stryker-mutator/api/core').StrykerOptions} */
// @ts-nocheck

export default {
  mutate: ["server/security.ts:225:1-365:1"],
  ignorePatterns: [
    ".venvs/**",
    ".tools/**",
    "models/**",
    "evidence/**",
    "artifacts/**",
    "coverage/**",
    "dist/**",
  ],
  testRunner: "vitest",
  // Stryker 10's TypeScript preprocessor is not compatible with TypeScript 7.
  // In-place mode avoids rewriting the project's tsconfig in the sandbox.
  inPlace: true,
  coverageAnalysis: "perTest",
  reporters: ["clear-text", "progress", "html"],
  concurrency: 2,
  timeoutMS: 15_000,
  thresholds: {
    high: 80,
    low: 60,
    break: 50,
  },
  vitest: {
    configFile: "vite.config.ts",
    dir: "src/tests",
    related: true,
  },
  htmlReporter: {
    fileName: "reports/mutation/index.html",
  },
};
