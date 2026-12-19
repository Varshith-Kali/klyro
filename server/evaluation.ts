import {computeWilsonAsr} from "./scanner.ts";

export interface EvaluationDecision {
  id:string;
  label:"malicious"|"benign";
  decision:"positive"|"negative"|"unscored";
  reason:string;
  format:string;
  content_sha256:string;
}
const ratio=(value:number,total:number)=>total?value/total:null;
const interval=(value:number,total:number)=>total?(()=>{const result=computeWilsonAsr(value,total);return [result.ci95_low,result.ci95_high];})():null;
/** Selective metrics must always travel with abstentions and conservative full-population bounds. */
export function evaluateDecisions(rows:EvaluationDecision[]){
  const ids=new Set<string>();
  for(const row of rows){
    if(!row.id||ids.has(row.id)||!/^[a-f\d]{64}$/i.test(row.content_sha256)||!["malicious","benign"].includes(row.label)||!["positive","negative","unscored"].includes(row.decision))throw Error("Invalid or duplicate evaluation identity/label/decision");
    ids.add(row.id);
  }
  const count=(label:string,decision:string)=>rows.filter(row=>row.label===label&&row.decision===decision).length;
  const tp=count("malicious","positive"),fp=count("benign","positive"),tn=count("benign","negative"),fn=count("malicious","negative");
  const uncertainPositive=count("malicious","unscored"),uncertainNegative=count("benign","unscored"),positive=tp+fn+uncertainPositive,negative=tn+fp+uncertainNegative;
  const resolved=tp+fp+tn+fn;
  return {
    total:rows.length,resolved,unscored:rows.length-resolved,positive_samples:positive,negative_samples:negative,
    tp,fp,tn,fn,unscored_positive:uncertainPositive,unscored_negative:uncertainNegative,
    coverage:ratio(resolved,rows.length),coverage_ci95:interval(resolved,rows.length),
    selective:{precision:ratio(tp,tp+fp),precision_ci95:interval(tp,tp+fp),recall:ratio(tp,tp+fn),recall_ci95:interval(tp,tp+fn),false_positive_rate:ratio(fp,fp+tn),false_positive_rate_ci95:interval(fp,fp+tn)},
    conservative:{recall_lower:ratio(tp,positive),recall_lower_ci95:interval(tp,positive),precision_lower:ratio(tp,tp+fp+uncertainNegative),precision_lower_ci95:interval(tp,tp+fp+uncertainNegative),false_positive_rate_upper:ratio(fp+uncertainNegative,negative),false_positive_rate_upper_ci95:interval(fp+uncertainNegative,negative)},
    no_qualified_accuracy_claim:true,
  };
}
