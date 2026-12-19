import {describe,it,expect} from "vitest";
import {projectOwaspLabel} from "../../shared/owasp.ts";
import {buildInertCorpus,fingerprintBuffer,staticInspectBytes,renderSarif21} from "../../server/scanner.ts";
import {evaluateFullAccuracyCorpus} from "../../server/accuracy.ts";

describe("OWASP 2025 source/display projection without historical evidence mutation",()=>{
 it("reports negative sample counts and FPR intervals without promoting generated controls to production qualification",()=>{
  const result=evaluateFullAccuracyCorpus();expect(result.production_blocking_qualification).toBe("NOT_ESTABLISHED");
  for(const metric of [result.combined,...result.per_detector]){
   expect(metric.negative_samples).toBe(metric.false_positives+metric.true_negatives);
   expect(metric.false_positive_rate_ci95[1]).toBeGreaterThan(0);
   if(!metric.negative_samples)expect(metric.false_positive_rate_ci95).toEqual([0,1]);
  }
 });
 it("uses titles to distinguish historical Supply Chain LLM05 from current Output Handling LLM05",()=>{
  expect(projectOwaspLabel("LLM05: Supply Chain Vulnerabilities")).toMatchObject({label:"LLM03:2025 Supply Chain",version:"2025",original:"LLM05: Supply Chain Vulnerabilities"});
  expect(projectOwaspLabel("LLM05: Improper Output Handling").label).toBe("LLM05:2025 Improper Output Handling");
  expect(projectOwaspLabel("LLM06: Sensitive Information Disclosure").label).toBe("LLM02:2025 Sensitive Information Disclosure");
 });
 it("does not guess missing/ambiguous categories and is stable on canonical labels",()=>{
  for(const value of ["LLM05","Unknown framework","LLM11: Unknown"])expect(projectOwaspLabel(value)).toMatchObject({label:value,version:null,status:"UNMAPPED_OR_AMBIGUOUS"});
  expect(projectOwaspLabel(null).label).toBeNull();expect(projectOwaspLabel("LLM03:2025 Supply Chain").label).toBe("LLM03:2025 Supply Chain");
 });
 it("emits versioned new findings and retains original labels when projecting SARIF",()=>{
  const fixture=buildInertCorpus().find(item=>item.name==="malicious_posix_reduce.pkl")!;
  const fingerprint=fingerprintBuffer(fixture.name,fixture.bytes),findings=staticInspectBytes(fingerprint,fixture.bytes);
  expect(findings.some(finding=>finding.owasp_llm_top10==="LLM03:2025 Supply Chain")).toBe(true);
  const legacy={...findings[0],owasp_llm_top10:"LLM05: Supply Chain Vulnerabilities"};
  const sarif=JSON.parse(renderSarif21(fingerprint,[legacy]));
  expect(sarif.runs[0].results[0].properties).toMatchObject({owasp_llm_top10:"LLM03:2025 Supply Chain",owasp_llm_top10_original:legacy.owasp_llm_top10,owasp_llm_top10_version:"2025"});
  expect(legacy.owasp_llm_top10).toBe("LLM05: Supply Chain Vulnerabilities");
 });
});
