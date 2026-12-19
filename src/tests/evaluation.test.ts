import {describe,it,expect} from "vitest";
import {evaluateDecisions,type EvaluationDecision} from "../../server/evaluation.ts";
const row=(id:string,label:EvaluationDecision["label"],decision:EvaluationDecision["decision"]):EvaluationDecision=>({id,label,decision,content_sha256:"a".repeat(64),format:"test",reason:"generated metric control"});
describe("evaluation with abstention, fixed source labels and complete denominators",()=>{
 it("does not reward abstaining on positive cases or hide unscored negative cases",()=>{
  const report=evaluateDecisions([row("tp","malicious","positive"),row("tn","benign","negative"),row("up","malicious","unscored"),row("un","benign","unscored")]);
  expect(report).toMatchObject({total:4,resolved:2,unscored:2,coverage:0.5,positive_samples:2,negative_samples:2});
  expect(report.selective.precision).toBe(1);expect(report.conservative.precision_lower).toBe(0.5);expect(report.conservative.recall_lower).toBe(0.5);expect(report.conservative.false_positive_rate_upper).toBe(0.5);
 });
 it("returns undefined rates as null and never treats an empty denominator as perfect accuracy",()=>{
  const report=evaluateDecisions([row("uncertain","malicious","unscored")]);expect(report.selective.precision).toBeNull();expect(report.selective.recall).toBeNull();expect(report.conservative.recall_lower).toBe(0);
 });
 it("rejects duplicate sample identities and leaves caller labels unchanged",()=>{
  const rows=[row("one","benign","positive")],before=JSON.stringify(rows);evaluateDecisions(rows);expect(JSON.stringify(rows)).toBe(before);expect(()=>evaluateDecisions([...rows,...rows])).toThrow(/duplicate/);
 });
});
