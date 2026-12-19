import crypto from "node:crypto";
import {inspectByTaxonomy} from "../../server/taxonomy.ts";
import {evaluateDecisions,type EvaluationDecision} from "../../server/evaluation.ts";
import {computeBinaryMetrics,type EvalRecord} from "../qa/metrics.ts";
import {freezeIndependentManifest,type IndependentFixture} from "./independent_corpus.ts";

/** Original labels/bytes stay immutable; both interpretations are reported, never substituted silently. */
export function evaluateArtifactCorpus(fixtures:IndependentFixture[]){
  const rows:EvaluationDecision[]=[],legacy:EvalRecord[]=[];
  for(const item of fixtures){
    if(item.label==="ambiguous")throw Error("This binary evaluation requires the unchanged binary source labels");
    const scan=inspectByTaxonomy(item.file_name,item.bytes),securitySignals=scan.findings.filter(finding=>finding.category!=="coverage_gap");
    const coverageOnly=scan.findings.length>0&&!securitySignals.length;
    const decision=scan.unsupported||coverageOnly||scan.verdict==="unknown"?"unscored":securitySignals.length?"positive":"negative";
    rows.push({id:item.id,label:item.label,decision,reason:scan.unsupported?"unsupported_format":coverageOnly?"coverage_failure_is_not_a_malware_verdict":scan.verdict==="unknown"?"unknown_outcome":securitySignals.length?"static_security_signal_not_confirmed_exploitation":"no_signal_in_completed_scope",format:item.format,content_sha256:crypto.createHash("sha256").update(item.bytes).digest("hex")});
    legacy.push({id:item.id,label:item.label,predicted:scan.unsupported?"unsupported":scan.verdict==="malicious"||scan.verdict==="suspicious"||scan.findings.length?"positive":scan.verdict==="unknown"?"unknown":"negative",format:item.format,technique_class:item.technique_class});
  }
  const summary=evaluateDecisions(rows),legacyMetrics=computeBinaryMetrics(legacy,0.1);
  return {protocol:"ARTIFACT_SIGNAL_AND_COVERAGE_EVALUATION_1",scope:"GENERATED_CONTROLS_NOT_INDEPENDENT_REAL_MODEL_MALWARE_ACCURACY",manifest_sha256:freezeIndependentManifest(fixtures),labels_changed:false,rows,summary,by_format:Object.fromEntries([...new Set(rows.map(row=>row.format))].map(format=>[format,evaluateDecisions(rows.filter(row=>row.format===format))])),legacy_any_finding_metrics:legacyMetrics,qualification:{status:"NOT_ESTABLISHED",legacy_threshold_passed:legacyMetrics.precision_ci95[0]>=0.9&&legacyMetrics.recall_ci95[0]>=0.9&&legacyMetrics.fp===0,reason:"Conditional scores do not qualify the unscored population or real models. Original raw gate and conservative bounds remain visible."}};
}
