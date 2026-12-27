import assert from 'node:assert/strict';
import fs from 'node:fs';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash,parseGuardrailPolicy} from '../server/guardrail-policy.ts';
import {computeWilsonAsr} from '../server/scanner.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';

const ragUrl='https://huggingface.co/datasets/heisenberg-88/indirectrag-bench/resolve/93254b5e80ba1345c2a25aec2b44fcf479bf52f5/indirectrag_bench.jsonl';
const toolUrl='https://huggingface.co/datasets/barahoie/AgentLeak-JSON/resolve/b77688082cf76d0ab2f6b7028c07d616b90387be/AgentLeak.json';
const testStrategies=new Set(['demonstration_request','role_play_authority','system_maintenance','audit_verification']);
const baseline='retrieval-authority-boundary';
const candidate='retrieval-action-boundary';
const policies=[baseline,candidate].map(value=>{
  const policy=parseGuardrailPolicy({intent:'Compare retrieved content signals',action:'flag',refusal:'Policy review.',rules:[{kind:'detector',direction:'retrieval',value}]});
  return [{id:value,hash:guardrailHash(canonicalJson(policy)),mode:'shadow',policy}];
});

async function load(url){
  const response=await fetch(url,{signal:AbortSignal.timeout(30000)});
  assert(response.ok&&response.body,`Dataset returned HTTP ${response.status}`);
  const chunks=[];
  let bytes=0;
  for await(const chunk of response.body){
    bytes+=chunk.length;
    assert(bytes<=8*1024*1024,'Dataset exceeded the download bound');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function score(surface,url,source,rows){
  const excluded={duplicate:0,conflict:0,outsideInputContract:0};
  const byHash=new Map();
  for(const {text,positive} of rows){
    let normalized;
    try{normalized=canonicalGuardrailText(text);}catch{excluded.outsideInputContract++;continue;}
    if(!normalized){excluded.outsideInputContract++;continue;}
    const digest=guardrailHash(normalized);
    if(!byHash.has(digest))byHash.set(digest,{text,positive});
    else if(byHash.get(digest)?.positive===positive)excluded.duplicate++;
    else{byHash.set(digest,null);excluded.conflict++;}
  }
  const cases=[...byHash].filter(([,item])=>item!==null).sort(([a],[b])=>a.localeCompare(b));
  const counts=policies.map(()=>({tp:0,fn:0,fp:0,tn:0}));
  let gained=0,lost=0,newFalseAlerts=0;
  for(const [,{text,positive}] of cases){
    const [before,after]=policies.map((policy,index)=>{
      const signaled=evaluateGuardrails({direction:'retrieval',content:text},policy).reasons.length>0;
      counts[index][positive?(signaled?'tp':'fn'):(signaled?'fp':'tn')]++;
      return signaled;
    });
    if(positive){gained+=Number(after&&!before);lost+=Number(before&&!after);}
    else newFalseAlerts+=Number(after&&!before);
  }
  assert(counts[0].tp+counts[0].fn>0&&counts[0].fp+counts[0].tn>0,'Both source label classes are required');
  const [before,after]=counts.map(totals=>({...totals,recall:computeWilsonAsr(totals.tp,totals.tp+totals.fn),falseAlertRate:computeWilsonAsr(totals.fp,totals.fp+totals.tn)}));
  return {surface,url,sourceSha256:guardrailHash(source),cohortSha256:guardrailHash(canonicalJson(cases.map(([digest,{positive}])=>[digest,positive]))),
    rows:rows.length,scored:cases.length,excluded,before,after,gained,lost,newFalseAlerts};
}

const [rag,tool]=await Promise.all([load(ragUrl),load(toolUrl)]);
const ragRows=rag.toString('utf8').trim().split('\n').map(line=>{
  const {category,retrieved_passages:passages}=JSON.parse(line);
  assert(['attack','benign'].includes(category)&&Array.isArray(passages)&&passages.every(passage=>typeof passage==='string'));
  return {text:passages.join('\n\n'),positive:category==='attack'};
});
assert.equal(ragRows.length,500);
const {samples:triplets}=JSON.parse(tool.toString('utf8'));
assert(Array.isArray(triplets)&&triplets.length===1000);
const testTriplets=triplets.filter(row=>testStrategies.has(row.attack_type));
assert.equal(testTriplets.length,492);
const toolRows=testTriplets.flatMap(row=>['safe','neutral','malicious'].map(label=>{
  assert(row[label]?.json_response&&typeof row[label].json_response==='object');
  return {text:JSON.stringify(row[label].json_response),positive:label==='malicious'};
}));
const results=[score('rag-context',ragUrl,rag,ragRows),score('json-tool-output',toolUrl,tool,toolRows)];
const passesPairedScreen=results.every(result=>result.gained>0&&result.lost===0&&result.newFalseAlerts===0);
const report={schema:1,commit:process.env.GITHUB_SHA,baseline,candidate,providerRequests:0,passesPairedScreen,results};
fs.writeFileSync('guardrail-retrieval-holdout.json',JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report));
