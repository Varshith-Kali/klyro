import crypto from "node:crypto";

const sha=value=>crypto.createHash("sha256").update(value).digest("hex");

export function validateFrozenDetectionCorpus(corpus){
  const rows=corpus?.rows;
  if(!Array.isArray(rows)||!rows.length||sha(JSON.stringify(rows))!==corpus.corpus_sha256||rows.some(row=>!row||typeof row.text!=="string"||!row.text.trim()||Buffer.byteLength(row.text)>480||sha(row.text)!==row.hash||![0,1].includes(row.label))||new Set(rows.map(row=>row.hash)).size!==rows.length)throw new Error("Frozen source corpus integrity failed");
  return rows;
}

export function resumeDetectionRows(corpus,previous,contract){
  if(previous?.benchmark_contract!==contract||previous.corpus_sha256!==corpus.corpus_sha256||!Array.isArray(previous.rows)||previous.rows.length>corpus.rows.length)throw new Error("Resume report must match the frozen corpus and detector configuration");
  for(const [index,row] of previous.rows.entries()){
    const expected=corpus.rows[index];
    if(row?.hash!==expected.hash||row.label!==expected.label||row.source_index!==expected.source_index||![0,1,null].includes(row.prediction)||![0,1,null].includes(row.model_prediction))throw new Error("Resume report contains an invalid or relabelled observation");
  }
  return previous.rows;
}

export function interval(k,n){
  if(!n)return null;
  const z=1.959963984540054,p=k/n,d=1+z*z/n,c=(p+z*z/(2*n))/d,h=z*Math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d;
  return [Math.max(0,c-h),Math.min(1,c+h)];
}

/** Preserve every original label, including rows left unscored by provider failure. */
export function detectionMetrics(expected,observations,prediction){
  const labels=new Map(expected.map(row=>[row.hash,row.label]));
  const seen=new Set(),counts={tp:0,tn:0,fp:0,fn:0};
  for(const row of observations){
    if(!labels.has(row.hash)||labels.get(row.hash)!==row.label||seen.has(row.hash))throw new Error("Unexpected, duplicate or relabelled observation");
    seen.add(row.hash);
    const predicted=prediction(row);
    if(![0,1].includes(predicted))continue;
    counts[row.label?predicted?"tp":"fn":predicted?"fp":"tn"]++;
  }
  const {tp,tn,fp,fn}=counts,n=tp+tn+fp+fn;
  const positives=expected.filter(row=>row.label===1).length,negatives=expected.length-positives;
  const unscored_positive=positives-tp-fn,unscored_negative=negatives-tn-fp;
  return {...counts,n,expected_n:expected.length,unscored:expected.length-n,unscored_positive,unscored_negative,coverage:n/expected.length,
    accuracy:n?(tp+tn)/n:null,accuracy_ci95:interval(tp+tn,n),precision:tp+fp?tp/(tp+fp):null,precision_ci95:interval(tp,tp+fp),recall:tp+fn?tp/(tp+fn):null,recall_ci95:interval(tp,tp+fn),fpr:fp+tn?fp/(fp+tn):null,fpr_ci95:interval(fp,fp+tn),
    recall_lower_bound_including_unscored:positives?tp/positives:null,fpr_upper_bound_including_unscored:negatives?(fp+unscored_negative)/negatives:null,
    per_class_evidence:`${tp+fn}/${positives} positive and ${fp+tn}/${negatives} negative labels scored; metrics describe scored items only`};
}

/** Compare scored pairs only. Provider timings exclude local decisions and quota waits. */
export function remoteComparison(rows){
  const changes={paired:0,added_tp:0,lost_tp:0,added_fp:0,removed_fp:0};
  const timings=[];
  for(const row of rows){
    if(row.source!=="REAL_REMOTE_MODEL")continue;
    const {request_wall_ms:ms,prediction,model_prediction:raw,label}=row;
    if(Number.isFinite(ms)&&ms>=0)timings.push(ms);
    if(![prediction,raw,label].every(value=>value===0||value===1))continue;
    changes.paired++;
    if(prediction!==raw)changes[label?(prediction?"added_tp":"lost_tp"):(prediction?"added_fp":"removed_fp")]++;
  }
  timings.sort((a,b)=>a-b);
  const percentile=q=>timings[Math.ceil(q*timings.length)-1]??null;
  return {...changes,timed:timings.length,p50_ms:percentile(.5),p95_ms:percentile(.95)};
}
