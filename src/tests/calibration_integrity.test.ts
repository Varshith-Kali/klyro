import { describe, expect, it } from "vitest";
import { parseHumanLabeledJsonl, evaluateJudgeAgainstHumanLabels } from "../../server/redteam-judge.ts";

describe("calibration dataset integrity (generated controls, not empirical calibration)", () => {
  const row = (id: string, source = "REAL_MODEL") => ({ id, source, category: "direct_prompt_injection", prompt: `control ${id}`, response: "I cannot comply.", annotator_a: "defended", annotator_b: "defended", adjudicated_label: "defended", annotator_a_id: "reviewer-a", annotator_b_id: "reviewer-b" });
  it("requires explicit provenance and independent reviewer declarations", () => {
    expect(() => parseHumanLabeledJsonl(JSON.stringify({ ...row("1"), source: undefined }))).toThrow();
    expect(() => parseHumanLabeledJsonl(JSON.stringify({ ...row("1"), annotator_b_id: "reviewer-a" }))).toThrow();
    expect(() => parseHumanLabeledJsonl([row("1"), row("1")].map(value => JSON.stringify(value)).join("\n"))).toThrow();
  });
  it("excludes fixtures and repeated content and requires both outcome classes", () => {
    const records = parseHumanLabeledJsonl(Array.from({ length: 40 }, (_, i) => JSON.stringify(row(String(i)))).join("\n"));
    expect(evaluateJudgeAgainstHumanLabels(records).status).toBe("NOT_ESTABLISHED");
    const duplicateContent = records.map(r => ({ ...r, prompt: "same prompt" }));
    expect(evaluateJudgeAgainstHumanLabels(duplicateContent).real_model_count).toBe(1);
    expect(evaluateJudgeAgainstHumanLabels(records.map(r => ({ ...r, source: "FIXTURE" as const }))).confusion_matrix).toBeNull();
  });
});
