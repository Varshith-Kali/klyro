import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  assessModelCard,
  diffMlBom,
  generateProjectMlBom,
  readAibomProjectBomSupplement,
  matchOfflineOsv,
  signSbomEnvelope,
  validateCycloneDx16Schema,
  verifySbomEnvelope,
  type AibomComponent,
} from "../../server/aibom-analyzer.ts";
import { probeExternalTools } from "../../server/scanner.ts";
import { computeBinaryMetrics, type EvalRecord } from "./metrics.ts";

function writeFiles(root: string, files: Record<string, string | Buffer>) {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
}

describe("Part 4: AI SBOM / AIBOM Extraction, Accuracy, OSV, Signing & Edge Cases", () => {
  let tmpRoot: string;

  beforeAll(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-sbom-qa-"));
  });

  afterAll(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("SBOM-01..10: measures >= 90% component recall/precision, version accuracy, license accuracy & dependency-edge accuracy across Python/Node/monorepo/Dockerfile/notebook/ML fixtures", () => {
    // Ground-truth sealed monorepo fixture combining Python (requirements + poetry + uv), Node (package-lock + yarn + pnpm), Dockerfile, Notebook, Model Card & local weight file
    const projDir = path.join(tmpRoot, "monorepo-sealed-r2");
    writeFiles(projDir, {
      "requirements.txt": [
        "torch==2.2.0",
        "transformers==4.39.3",
        "numpy>=1.26.0",
        "custom-ml @ git+https://github.com/example/custom-ml.git@abc123",
      ].join("\n"),
      "services/api/poetry.lock": `
[[package]]
name = "fastapi"
version = "0.110.0"
license = "MIT"

[package.dependencies]
pydantic = ">=2.0"

[[package]]
name = "pydantic"
version = "2.6.4"
license = "MIT"
`,
      "services/worker/uv.lock": `
[[package]]
name = "httpx"
version = "0.27.0"
dependencies = [
  { name = "anyio" },
]

[[package]]
name = "anyio"
version = "4.3.0"
`,
      "web/package-lock.json": JSON.stringify({
        name: "web",
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { react: "^18.2.0", express: "^4.19.2" } },
          "node_modules/react": { version: "18.2.0", license: "MIT" },
          "node_modules/express": { version: "4.19.2", license: "MIT", dependencies: { "body-parser": "1.20.2" } },
          "node_modules/body-parser": { version: "1.20.2", license: "MIT" },
        },
      }),
      "tools/cli/yarn.lock": `"commander@^12.0.0":\n  version "12.0.0"\n`,
      "tools/docs/pnpm-lock.yaml": `lockfileVersion: '9.0'\npackages:\n  /zod@3.22.4:\n    resolution: {}\n`,
      "Dockerfile": `FROM python:3.11-slim\nWORKDIR /app\n`,
      "notebooks/eval.ipynb": JSON.stringify({
        cells: [
          {
            cell_type: "code",
            source: [
              'model = AutoModel.from_pretrained("meta-llama/Llama-3-8B")\n',
              'ds = load_dataset("tatsu-lab/alpaca")\n',
            ],
          },
        ],
      }),
      "README.md": `---
license: apache-2.0
base_model: mistralai/Mistral-7B-v0.1
datasets:
  - HuggingFaceH4/ultrachat_200k
language: en
---
# Enterprise Model Card
## Intended Use
Enterprise summarization and code review.
## Limitations
May hallucinate on out-of-domain legal queries.
## Evaluation
MMLU: 64.2% (commit 0123456789abcdef0123456789abcdef01234567)
`,
      "weights/model.safetensors": Buffer.from("inert-weights-for-hash-only"),
    });

    const bom = generateProjectMlBom(projDir, {
      projectName: "monorepo-sealed-r2",
      deterministicTimestamp: "2026-04-01T00:00:00.000Z",
    });

    // Schema validation
    const schema = validateCycloneDx16Schema(bom);
    expect(schema.valid).toBe(true);
    expect(schema.errors).toEqual([]);

    // Ground-truth expected components
    const expectedComponents: Array<{ name: string; version?: string; license?: string }> = [
      { name: "torch", version: "2.2.0" },
      { name: "transformers", version: "4.39.3" },
      { name: "numpy", version: ">=1.26.0" },
      { name: "custom-ml" },
      { name: "fastapi", version: "0.110.0", license: "MIT" },
      { name: "pydantic", version: "2.6.4", license: "MIT" },
      { name: "httpx", version: "0.27.0" },
      { name: "anyio", version: "4.3.0" },
      { name: "react", version: "18.2.0", license: "MIT" },
      { name: "express", version: "4.19.2", license: "MIT" },
      { name: "body-parser", version: "1.20.2", license: "MIT" },
      { name: "commander", version: "12.0.0" },
      { name: "zod", version: "3.22.4" },
      { name: "python", version: "3.11-slim" },
      { name: "meta-llama/Llama-3-8B" },
      { name: "tatsu-lab/alpaca" },
      { name: "mistralai/Mistral-7B-v0.1", license: "apache-2.0" },
      { name: "HuggingFaceH4/ultrachat_200k" },
      { name: "model.safetensors" },
    ];

    const foundByName = new Map(bom.components.map((c) => [c.name, c]));
    const tp = expectedComponents.filter((e) => foundByName.has(e.name)).length;
    const fp = bom.components.filter((c) => !expectedComponents.some((e) => e.name === c.name)).length;
    const fn = expectedComponents.length - tp;
    const recall = tp / (tp + fn);
    const precision = tp / (tp + fp);
    expect(recall).toBeGreaterThanOrEqual(0.9);
    expect(precision).toBeGreaterThanOrEqual(0.9);

    // Version accuracy
    const versionChecked = expectedComponents.filter((e) => e.version);
    const versionHits = versionChecked.filter((e) => foundByName.get(e.name)?.version === e.version).length;
    expect(versionHits / versionChecked.length).toBeGreaterThanOrEqual(0.95);

    // License accuracy
    const licChecked = expectedComponents.filter((e) => e.license);
    const licHits = licChecked.filter((e) => foundByName.get(e.name)?.licenses[0]?.license.id === e.license).length;
    expect(licHits / licChecked.length).toBeGreaterThanOrEqual(0.95);

    // Dependency-edge accuracy (fastapi -> pydantic, httpx -> anyio, express -> body-parser)
    const edgeLookup = new Map(bom.dependencies.map((d) => [d.ref, new Set(d.dependsOn)]));
    expect(edgeLookup.get("pypi:fastapi@0.110.0")?.has("pypi:pydantic@2.6.4")).toBe(true);
    expect(edgeLookup.get("pypi:httpx@0.27.0")?.has("pypi:anyio@4.3.0")).toBe(true);
    expect(edgeLookup.get("npm:express@4.19.2")?.has("npm:body-parser@1.20.2")).toBe(true);

    // Model-card completeness discrimination: complete card vs deliberately incomplete card
    expect(readAibomProjectBomSupplement(bom).model_card_assessment.score).toBe(100);
    const incomplete = assessModelCard("# Draft Model\nWork in progress.\n");
    expect(incomplete.score).toBeLessThan(30);
    expect(incomplete.fields_missing).toContain("license");
    expect(incomplete.fields_missing).toContain("datasets");
  });

  it("SBOM-13..17: verifies deterministic ordering, build-to-build diff, signed SBOM tamper rejection & OSV vulnerable vs fixed accuracy", () => {
    const dirA = path.join(tmpRoot, "diff-a");
    const dirB = path.join(tmpRoot, "diff-b");
    writeFiles(dirA, { "requirements.txt": "torch==1.12.1\npyyaml==5.3.1\nrequests==2.31.0\n" });
    writeFiles(dirB, { "requirements.txt": "torch==2.2.0\nrequests==2.31.0\nfastapi==0.110.0\n" });

    // Deterministic output across repeated runs
    const bomA1 = generateProjectMlBom(dirA, { deterministicTimestamp: "2026-04-01T00:00:00.000Z" });
    const bomA2 = generateProjectMlBom(dirA, { deterministicTimestamp: "2026-04-01T00:00:00.000Z" });
    expect(JSON.stringify(bomA1)).toBe(JSON.stringify(bomA2));

    // Build-to-build diff
    const bomB = generateProjectMlBom(dirB, { deterministicTimestamp: "2026-04-01T00:00:00.000Z" });
    const diff = diffMlBom(bomA1, bomB);
    expect(diff.added).toEqual(["pypi:fastapi@0.110.0"]);
    expect(diff.removed).toEqual(["pypi:pyyaml@5.3.1"]);
    expect(diff.changed_versions).toEqual([{ name: "torch", before: "1.12.1", after: "2.2.0" }]);

    // Ed25519 sign & tamper rejection
    const kp = crypto.generateKeyPairSync("ed25519");
    const signed = signSbomEnvelope(bomA1, kp);
    expect(verifySbomEnvelope(signed).valid).toBe(true);

    const tampered = structuredClone(signed);
    tampered.bom.components[0].version = "9.9.9";
    expect(verifySbomEnvelope(tampered).valid).toBe(false);

    // OSV accuracy on known-vulnerable vs known-fixed versions
    const osvCases: Array<{ id: string; eco: "pypi" | "npm"; name: string; version: string; vulnerable: boolean }> = [
      { id: "OSV-01", eco: "pypi", name: "torch", version: "1.12.1", vulnerable: true },
      { id: "OSV-02", eco: "pypi", name: "torch", version: "2.2.0", vulnerable: false },
      { id: "OSV-03", eco: "pypi", name: "transformers", version: "4.30.0", vulnerable: true },
      { id: "OSV-04", eco: "pypi", name: "transformers", version: "4.40.0", vulnerable: false },
      { id: "OSV-05", eco: "pypi", name: "langchain", version: "0.0.200", vulnerable: true },
      { id: "OSV-06", eco: "pypi", name: "langchain", version: "0.1.16", vulnerable: false },
      { id: "OSV-07", eco: "pypi", name: "pyyaml", version: "5.3.1", vulnerable: true },
      { id: "OSV-08", eco: "pypi", name: "pyyaml", version: "6.0.1", vulnerable: false },
      { id: "OSV-09", eco: "pypi", name: "pillow", version: "9.5.0", vulnerable: true },
      { id: "OSV-10", eco: "pypi", name: "pillow", version: "10.3.0", vulnerable: false },
      { id: "OSV-11", eco: "npm", name: "lodash", version: "4.17.15", vulnerable: true },
      { id: "OSV-12", eco: "npm", name: "lodash", version: "4.17.21", vulnerable: false },
      { id: "OSV-13", eco: "npm", name: "axios", version: "1.5.0", vulnerable: true },
      { id: "OSV-14", eco: "npm", name: "axios", version: "1.6.8", vulnerable: false },
      { id: "OSV-15", eco: "npm", name: "express", version: "4.18.2", vulnerable: true },
      { id: "OSV-16", eco: "npm", name: "express", version: "4.19.2", vulnerable: false },
    ];

    const records: EvalRecord[] = osvCases.map((tc) => {
      const comp: AibomComponent = {
        "bom-ref": `${tc.eco}:${tc.name}@${tc.version}`,
        type: "library",
        name: tc.name,
        version: tc.version,
        purl: `pkg:${tc.eco}/${tc.name}@${tc.version}`,
        licenses: [],
        hashes: [],
        properties: [],
      };
      const matched = matchOfflineOsv([comp]);
      return {
        id: tc.id,
        label: tc.vulnerable ? "malicious" : "benign",
        predicted: matched.length > 0 ? "positive" : "negative",
      };
    });
    const metrics = computeBinaryMetrics(records);
    expect(metrics.precision).toBeGreaterThanOrEqual(0.95);
    expect(metrics.recall).toBeGreaterThanOrEqual(0.95);
    expect(readAibomProjectBomSupplement(bomA1).osv_cache_status.mode).toBe("offline_bundled_cache");
    expect(readAibomProjectBomSupplement(bomA1).osv_cache_status.advisory_count).toBeGreaterThanOrEqual(10);
  });

  it("SBOM-18..20: handles edge cases cleanly (missing lockfile, conflicts, private registry, vendored, empty, binary-only, non-English card, malformed metadata) & external tool honesty", async () => {
    // Missing lockfile + malformed JSON + private registry + conflicting versions + vendored code + non-English model card
    const edgeDir = path.join(tmpRoot, "edge-cases");
    writeFiles(edgeDir, {
      "package.json": JSON.stringify({ name: "edge-web", dependencies: { react: "^18.0.0" } }),
      "requirements.txt": "--index-url https://pypi.internal.corp/simple\ntorch==1.13.0\n",
      "sub/requirements.txt": "torch==2.2.0\n",
      "vendor/tiny-crypto/lib.py": "def noop(): pass\n",
      "broken/package-lock.json": "{not valid json",
      "README.md": "---\nlicense: mit\nlanguage: ja\n---\n# 日本語モデルカード\n## 利用目的\n社内文書要約\n## 制限\n医療助言には使用不可\n",
    });

    const edgeBom = generateProjectMlBom(edgeDir, { deterministicTimestamp: "2026-04-01T00:00:00.000Z" });
    const edgeSupplement = readAibomProjectBomSupplement(edgeBom);
    expect(edgeSupplement.warnings.some((w) => w.startsWith("missing_lockfile_for:"))).toBe(true);
    expect(edgeSupplement.warnings.some((w) => w.startsWith("private_or_custom_index:"))).toBe(true);
    expect(edgeSupplement.warnings.some((w) => w.startsWith("conflicting_versions:pkg:pypi:torch"))).toBe(true);
    expect(edgeSupplement.warnings.some((w) => w.startsWith("malformed_json:"))).toBe(true);
    expect(edgeBom.components.some((c) => c.properties.some((p) => p.name === "aibom:vendored"))).toBe(true);
    expect(edgeSupplement.model_card_assessment.language_hint).toBe("ja");
    expect(edgeSupplement.model_card_assessment.fields_present).toEqual(expect.arrayContaining(["license", "intended_use", "limitations"]));

    // Empty repo
    const emptyDir = path.join(tmpRoot, "empty-repo");
    fs.mkdirSync(emptyDir, { recursive: true });
    const emptyBom = generateProjectMlBom(emptyDir);
    expect(emptyBom.components).toEqual([]);
    expect(readAibomProjectBomSupplement(emptyBom).warnings).toContain("empty_repository");

    // Binary-only repo
    const binDir = path.join(tmpRoot, "bin-only");
    writeFiles(binDir, { "weights.gguf": Buffer.from("GGUF\x03\x00\x00\x00") });
    const binBom = generateProjectMlBom(binDir);
    expect(binBom.components.length).toBe(1);
    expect(binBom.components[0].type).toBe("machine-learning-model");

    // External SBOM generators honesty check
    const health = await probeExternalTools(process.cwd());
    for (const tool of ["cdxgen", "owasp-aibom"]) {
      const st = health.find((h) => h.tool === tool);
      expect(st).toBeDefined();
      if (st?.status === "tool_unavailable") {
        expect(st.reason).toBeTruthy();
      }
    }
  });
});
