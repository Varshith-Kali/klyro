import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  TypeScriptScannerEngine,
  validateCanonicalScanOutput,
  WARDEN_SCHEMA_VERSION,
} from "../../server/engine/interface.ts";
import { buildExpandedControlCorpus, loadRulesV2 } from "../../server/verdict.ts";

describe("B1: Single Source of Truth Schema, Rules v2 & Cross-Engine Conformance", () => {
  it("loads schemas/warden-v1.schema.json and schemas/rules-v2.json cleanly", () => {
    const schemaPath = path.resolve(process.cwd(), "schemas/warden-v1.schema.json");
    const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8")) as { $schema?: string; title?: string };
    expect(schema.$schema).toContain("json-schema.org");
    expect(schema.title).toContain("WARDEN");

    const rules = loadRulesV2();
    expect(rules.rules_version).toBe("2.1.0");
    expect(Object.keys(rules.tool_weights).length).toBeGreaterThanOrEqual(4);
    expect(rules.rules.length).toBeGreaterThanOrEqual(5);
  });

  it("TypeScriptScannerEngine produces schema-valid canonical output for every expanded corpus fixture", async () => {
    const engine = new TypeScriptScannerEngine();
    const corpus = buildExpandedControlCorpus();
    expect(corpus.length).toBeGreaterThanOrEqual(12);

    for (const fixture of corpus) {
      const output = await engine.scanBuffer(fixture.name, fixture.bytes);

      expect(output.schema_version).toBe(WARDEN_SCHEMA_VERSION);
      expect(output.engine_id).toBe("warden-ts-authoritative");

      const validation = validateCanonicalScanOutput(output);
      expect(validation.errors, `Fixture ${fixture.name} failed schema validation`).toEqual([]);
      expect(validation.valid).toBe(true);

      if (fixture.expected_positive) {
        expect(
          ["malicious", "suspicious", "review"].includes(output.consensus.merged_verdict),
          `Fixture ${fixture.name} expected positive verdict, got ${output.consensus.merged_verdict}`,
        ).toBe(true);
        expect(output.findings.length).toBeGreaterThan(0);
      } else {
        expect(output.consensus.merged_verdict, `Fixture ${fixture.name} should be clean`).toBe("clean");
        expect(output.findings.length).toBe(0);
      }
    }
  });

  it("rejects malformed documents in validateCanonicalScanOutput", () => {
    const res = validateCanonicalScanOutput({ schema_version: "0.0.0", engine_id: "" });
    expect(res.valid).toBe(false);
    expect(res.errors.length).toBeGreaterThan(0);
  });
});
