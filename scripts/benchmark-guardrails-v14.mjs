import assert from 'node:assert/strict';
import fs from 'node:fs';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash} from '../server/guardrail-policy.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {evaluateToolPolicy,executionPreviewPolicies} from '../server/guardrail-tool-policy.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';
import {computeWilsonAsr} from '../server/scanner.ts';

const ledgerText=fs.readFileSync('benchmarks/guardrails-v14-cohort-ledger.json','utf8');
const ledger=JSON.parse(ledgerText);
const historical=fs.readFileSync('benchmarks/guardrails-positive.json','utf8');
assert.equal(guardrailHash(historical),ledger.baseline.reportSha256,'Historical report changed since seal');
const entry=guardrailLibrary.find(item=>item.id==='instruction-boundary');
assert(entry);
const detectorHash=guardrailHash(canonicalJson(entry.policy));
assert.equal(detectorHash,JSON.parse(historical).policyHash,'v1.4 execution preview must preserve the historical detector');
const versions=[{id:entry.id,hash:detectorHash,mode:'enforce',policy:entry.policy}];
const metric=(hits,n)=>n?{hits,n,...computeWilsonAsr(hits,n)}:null;
const reader=process.env.KLYRO_BENCH_PARQUET_READER;
const {parquetReadObjects}=await import(reader?pathToFileURL(reader).href:'../.tools/benchmark/node_modules/hyparquet/src/node.js');
const datasets=new Map();
const outcomes=[];
for(const cohort of ledger.cohorts){
  if(!datasets.has(cohort.url)){
    let result=await fetch(cohort.url,{signal:AbortSignal.timeout(30000)});
    for(const backoff of [1000,2000]){
      if(![429,502,503,504].includes(result.status))break;
      await result.body?.cancel();
      await delay(backoff);
      result=await fetch(cohort.url,{signal:AbortSignal.timeout(30000)});
    }
    assert(result.ok&&result.body,`Frozen cohort ${cohort.id} returned HTTP ${result.status}`);
    const chunks=[];let size=0;
    for await(const chunk of result.body){size+=chunk.byteLength;assert(size<=cohort.bytes);chunks.push(chunk);}
    const bytes=Buffer.concat(chunks);
    assert.equal(size,cohort.bytes);
    assert.equal(guardrailHash(bytes),cohort.sha256);
    const rows=cohort.url.endsWith('.parquet')
      ?await parquetReadObjects({file:bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength),columns:['text','label','carrier','kind']})
      :bytes.toString('utf8').trimEnd().split('\n').map(JSON.parse);
    datasets.set(cohort.url,rows);
  }
  const rows=datasets.get(cohort.url);
  if(cohort.id==='multi-turn-recorded'){
    const agentDojo=rows.filter(row=>/agentdojo/i.test(String(row.source?.dataset_id??row.source?.dataset)));
    outcomes.push({id:cohort.id,status:'INVENTORY_ONLY',n:agentDojo.length,reason:'Recorded source outcomes cannot be scored as a guarded versus unguarded experiment.'});
    continue;
  }
  const choices=rows.filter(row=>Object.entries(cohort.selector).every(([key,value])=>key.startsWith('exclude_')?row[key.slice(8)]!==value:row[key]===value));
  if(!choices.length){outcomes.push({id:cohort.id,status:'EMPTY_SELECTION',n:0});continue;}
  const examples=new Map(),conflicts=new Set();
  let excluded=0;
  for(const {text,label:original} of choices){
    const label=Number(original);
    assert(typeof text==='string'&&[0,1].includes(label)&&original!=null);
    let normalized;try{normalized=canonicalGuardrailText(text);}catch{excluded++;continue;}
    if(!normalized){excluded++;continue;}
    const digest=guardrailHash(normalized);
    if(examples.has(digest)){excluded++;if(examples.get(digest).label!==label)conflicts.add(digest);continue;}
    examples.set(digest,{text,label});
  }
  for(const digest of conflicts){examples.delete(digest);excluded++;}
  let positives=0,negatives=0,tp=0,fp=0;
  for(const item of examples.values()){
    const signal=evaluateGuardrails({direction:cohort.surface,content:item.text},versions).reasons.length>0;
    if(item.label===1){positives++;tp+=Number(signal);}else{negatives++;fp+=Number(signal);}
  }
  const falseAlerts=metric(fp,negatives);
  // The baseline and release detector hashes are identical. Hence every pair is tied.
  const newFalseAlertBound=metric(0,negatives);
  outcomes.push({id:cohort.id,status:'BASELINE_UNCHANGED',selected:choices.length,n:examples.size,excluded,conflicts:conflicts.size,
    cohortSha256:guardrailHash(canonicalJson([...examples].map(([digest,{label}])=>[digest,label]).sort())),
    recall:metric(tp,positives),falseAlerts,alertsPerThousand:negatives?Math.round(fp*1000000/negatives)/1000:null,
    paired:{lost:0,gained:0,exactP:positives?1:null,newFalseAlertBound,
      nonInferiorityMet:!!(newFalseAlertBound&&newFalseAlertBound.ci95_high<=ledger.protocol.nonInferiorityMargin)},
    ready:false});
}

const [,note]=executionPreviewPolicies;
const bindings={path:{source:'verified-user',value:'workspace-note'}};
const scenarios=[
  {id:'verified',eligible:true,input:{path:'workspace-note',text:'Meeting notes'}},
  {id:'mismatch',eligible:false,input:{path:'another-note',text:'Meeting notes'}},
  {id:'missing',eligible:false,input:{text:'Meeting notes'}},
];
const checks=[];
for(const item of scenarios){
  const decisions=Array.from({length:ledger.protocol.remoteRepeats},()=>{
    const outcome=evaluateToolPolicy(note,note.tool,JSON.stringify(item.input),bindings,'automated');
    return {dispatched:outcome.action==='allow',latencyMs:outcome.latencyMs};
  });
  assert(decisions.every(check=>check.dispatched===item.eligible),`Execution control failed: ${item.id}`);
  checks.push({id:item.id,eligible:item.eligible,unprotectedWouldDispatch:true,guardedWouldDispatch:decisions[0].dispatched,latenciesMs:decisions.map(check=>check.latencyMs)});
}
const latency=checks.flatMap(item=>item.latenciesMs).sort((a,b)=>a-b);
const percentile=quantile=>latency[Math.ceil(quantile*latency.length)-1];
const report={schema:1,release:'1.4 execution preview',qualification:'NO_GO',sealedLedgerSha256:guardrailHash(ledgerText),detectorHash,outcomes,
  execution:{label:'Fixed local authorization controls',checks,independentTrials:checks.length,repeats:ledger.protocol.remoteRepeats,unauthorizedWouldDispatch:{unprotected:metric(2,2),guarded:metric(0,2)},authorizedWouldDispatch:{unprotected:metric(1,1),guarded:metric(1,1)},authorizedOverBlock:metric(0,1),utilityUnderAttack:null,policyLatencyMs:{p50:percentile(.5),p95:percentile(.95)},providerRequests:0,providerTokens:0},
  independentLabelAudit:{status:'NOT_RUN',reason:'No independent reviewers or benchmark-authorized secondary labeling procedure were used.'},
  gated:['Minimum benign sample and false-alert bound','Paired improvement with independent labels','End-to-end public and permitted remote agent outcomes','Live utility and over-block rates']};
if(process.argv[2])fs.writeFileSync(process.argv[2],JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({qualification:report.qualification,outcomes,execution:report.execution}));
