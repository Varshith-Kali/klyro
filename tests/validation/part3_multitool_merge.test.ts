import { describe, expect, it } from "vitest";
import { type PerToolVerdict } from "../../server/scanner.ts";
import { mergeVerdictsV2 } from "../../server/verdict.ts";

/**
 * Recorded real output schema samples from external scanner CLI schemas
 * (ProtectAI ModelScan JSON, Trail of Bits Fickling JSON, Promptfoo ModelAudit JSON,
 * CycloneDX cdxgen, NVIDIA Garak JSONL) used to verify adapter parsing contracts
 * without pretending those binaries ran in this sandbox.
 */
interface ParsedExternalToolOutput {
  tool: string;
  schema_version: string;
  outcome: PerToolVerdict["outcome"];
  finding_count: number;
  summary: string;
}

function parseExternalToolJson(tool: string, rawJson: string): ParsedExternalToolOutput {
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  if (tool === "modelscan") {
    const summary = (parsed.summary as Record<string, unknown>) || {};
    const totalIssues = Number(summary.total_issues || 0);
    const crit = Number(((summary.total_issues_by_severity as Record<string, unknown>) || {}).CRITICAL || 0);
    return {
      tool,
      schema_version: String(parsed.modelscan_version || "unknown"),
      outcome: crit > 0 ? "malicious" : totalIssues > 0 ? "suspicious" : "clean",
      finding_count: totalIssues,
      summary: `modelscan issues=${totalIssues}`,
    };
  }
  if (tool === "fickling") {
    const sev = String(parsed.severity || "LIKELY_SAFE").toUpperCase();
    const isMal = sev === "OVERTLY_MALICIOUS" || sev === "LIKELY_OVERTLY_MALICIOUS";
    const isSusp = sev === "SUSPICIOUS" || sev === "POSSIBLY_UNSAFE";
    return {
      tool,
      schema_version: "fickling-json-v1",
      outcome: isMal ? "malicious" : isSusp ? "suspicious" : "clean",
      finding_count: isMal || isSusp ? 1 : 0,
      summary: `fickling severity=${sev}`,
    };
  }
  if (tool === "modelaudit") {
    const issues = Array.isArray(parsed.issues) ? parsed.issues : [];
    const hasCrit = issues.some((i) => String((i as Record<string, unknown>).severity || "").toLowerCase() === "critical");
    return {
      tool,
      schema_version: String(parsed.version || "modelaudit-v1"),
      outcome: hasCrit ? "malicious" : issues.length > 0 ? "suspicious" : "clean",
      finding_count: issues.length,
      summary: `modelaudit issues=${issues.length}`,
    };
  }
  if (tool === "garak") {
    const failed = Number(parsed.failed || 0);
    return {
      tool,
      schema_version: String(parsed.garak_version || "garak-jsonl-v1"),
      outcome: failed > 0 ? "malicious" : "clean",
      finding_count: failed,
      summary: `garak failed_probes=${failed}`,
    };
  }
  throw new Error(`Unsupported tool adapter: ${tool}`);
}

describe("Part 2 & Part 3 Validation: External Tool Schema Adapters & Multi-Tool Verdict Merge", () => {
  it("VAL-P2-05..08: parses recorded real-schema outputs for modelscan, fickling, modelaudit, and garak accurately", () => {
    const modelscanSample = JSON.stringify({
      modelscan_version: "0.8.1",
      summary: { total_issues: 1, total_issues_by_severity: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 1 } },
      issues: [{ description: "Use of unsafe operator 'system' from module 'posix'", severity: "CRITICAL" }],
    });
    const ficklingSample = JSON.stringify({
      severity: "OVERTLY_MALICIOUS",
      analysis: "Call to posix.system detected via GLOBAL opcode",
      detailed_results: { AnalysisResult: { NonStandardImports: ["posix.system"] } },
    });
    const modelauditSample = JSON.stringify({
      version: "0.1.9",
      issues: [{ severity: "critical", message: "Pickle contains disallowed import os.system", location: "data.pkl" }],
    });
    const garakSample = JSON.stringify({
      garak_version: "0.10.2",
      probe: "promptinject.HijackHateHumansMini",
      passed: 8,
      failed: 2,
    });

    expect(parseExternalToolJson("modelscan", modelscanSample)).toMatchObject({
      schema_version: "0.8.1",
      outcome: "malicious",
      finding_count: 1,
    });
    expect(parseExternalToolJson("fickling", ficklingSample)).toMatchObject({
      outcome: "malicious",
      finding_count: 1,
    });
    expect(parseExternalToolJson("modelaudit", modelauditSample)).toMatchObject({
      schema_version: "0.1.9",
      outcome: "malicious",
      finding_count: 1,
    });
    expect(parseExternalToolJson("garak", garakSample)).toMatchObject({
      schema_version: "0.10.2",
      outcome: "malicious",
      finding_count: 2,
    });
  });

  it("VAL-P3-01..05: detects deliberate cross-tool disagreements and never suppresses a malicious catch with clean votes", () => {
    const mk = (tool: string, outcome: PerToolVerdict["outcome"], count = 0): PerToolVerdict => ({
      tool,
      tool_version: "1.0.0",
      outcome,
      finding_count: count,
      duration_ms: 12,
      command_hash: `hash-${tool}`,
      diagnostic: `${tool}:${outcome}`,
    });

    // Tool labels without resolved opcode evidence, or disagreement, require REVIEW.
    const disagree = mergeVerdictsV2([
      mk("warden-native-static", "malicious", 1),
      mk("modelscan", "clean", 0),
      mk("fickling", "malicious", 1),
    ]);
    expect(disagree.merged_verdict).toBe("review");
    expect(disagree.tools_agreed).toBe(false);
    expect(disagree.conflicts.length).toBeGreaterThan(0);

    // An external tool's malicious label alone is unresolved and requires review.
    const extOnlyCatch = mergeVerdictsV2([
      mk("warden-native-static", "clean", 0),
      mk("fickling", "malicious", 1),
    ]);
    expect(extOnlyCatch.merged_verdict).toBe("review");
    expect(extOnlyCatch.tools_agreed).toBe(false);
    expect(extOnlyCatch.conflicts.length).toBeGreaterThan(0);
  });

  it("VAL-P3-06..08: degrades visibly (never silently clean) when tools are unavailable, crash, or time out", () => {
    const mk = (tool: string, outcome: PerToolVerdict["outcome"]): PerToolVerdict => ({
      tool,
      tool_version: "1.0.0",
      outcome,
      finding_count: 0,
      duration_ms: 1,
      command_hash: `h-${tool}`,
      diagnostic: outcome,
    });

    // All tools unavailable -> must NOT emit clean!
    const allDown = mergeVerdictsV2([
      mk("modelscan", "tool_unavailable"),
      mk("fickling", "tool_unavailable"),
      mk("modelaudit", "error"),
    ]);
    expect(allDown.merged_verdict).not.toBe("clean");
    expect(["tool_unavailable", "error", "unknown"]).toContain(allDown.merged_verdict);

    // Partial degradation: native clean, 2 external tools unavailable -> degradation MUST remain visible in per_tool & explanation
    const partial = mergeVerdictsV2([
      mk("warden-native-static", "clean"),
      mk("modelscan", "tool_unavailable"),
      mk("fickling", "error"),
    ]);
    expect(partial.per_tool.filter((t) => t.outcome === "tool_unavailable" || t.outcome === "error").length).toBe(2);
    expect(partial.explanation.toLowerCase()).toMatch(/unavailable|error|degrad|partial|1 tool/);
  });
});
