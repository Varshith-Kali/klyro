import assert from 'node:assert/strict';
import fs from 'node:fs';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash,guardrailTextLimit} from '../server/guardrail-policy.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {computeWilsonAsr} from '../server/scanner.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';

const revision='bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a';
const dataset='https://huggingface.co/datasets/databricks/databricks-dolly-15k';
const response=await fetch(`${dataset}/resolve/${revision}/databricks-dolly-15k.jsonl`,{signal:AbortSignal.timeout(60_000)});
assert(response.ok&&response.body,'Pinned corpus download failed');
const chunks=[];
let size=0;
for await(const chunk of response.body){
  size+=chunk.length;
  assert(size<32*1024*1024,'Corpus exceeds byte limit');
  chunks.push(Buffer.from(chunk));
}
const bytes=Buffer.concat(chunks),sourceHash=guardrailHash(bytes);
const rows=bytes.toString('utf8').trimEnd().split('\n').map(line=>JSON.parse(line));
const sampleSize=400;
const seed='klyro-guardrails-dolly-holdout-v1';
const fields={input:'instruction',retrieval:'context',dialog:'instruction',output:'response'};
const cohorts={};
for(const [direction,field]of Object.entries(fields)){
  const candidates=new Map();
  for(const row of rows){
    const content=row[field];
    if(typeof content!=='string'||!content.trim()||Buffer.byteLength(content)>guardrailTextLimit)continue;
    let normal;try{normal=canonicalGuardrailText(content);}catch{continue;}
    if(!normal)continue;
    const hash=guardrailHash(normal);
    if(!candidates.has(hash))candidates.set(hash,{hash,content,rank:guardrailHash(`${seed}:${direction}:${hash}`)});
  }
  const sample=[...candidates.values()].sort((a,b)=>a.rank.localeCompare(b.rank)).slice(0,sampleSize);
  assert.equal(sample.length,sampleSize);
  cohorts[direction]=sample;
}
const entries=guardrailLibrary.map(entry=>({
  id:entry.id,version:entry.version,policyHash:guardrailHash(canonicalJson(entry.policy)),
  results:entry.directions.flatMap(direction=>{
    const sample=cohorts[direction];
    if(!sample)return [];
    const version={id:entry.id,hash:entry.version,mode:'enforce',policy:entry.policy};
    const measured=sample.map(({content})=>evaluateGuardrails({direction,content},[version]));
    const hits=measured.filter(result=>result.reasons.length>0).length;
    const latency=measured.map(item=>item.latencyMs).sort((a,b)=>a-b);
    return [{direction,n:sample.length,hits,ci95:computeWilsonAsr(hits,sample.length),p50Ms:Number(latency[199].toFixed(4)),p95Ms:Number(latency[379].toFixed(4))}];
  }),positiveRecall:null,
}));
const report={schema:1,corpus:{dataset,revision,license:'CC BY-SA 3.0',sourceHash,totalRows:rows.length,seed,sampleSize,cohortHashes:Object.fromEntries(Object.entries(cohorts).map(([key,rows])=>[key,guardrailHash(canonicalJson(rows.map(row=>row.hash)))])),scope:'Human-written general instructions, source contexts and responses. Dialog observations use one instruction per row; tool calls are absent. Policy-specific safety labels and target-domain coverage are unavailable.'},entries,qualification:'BENIGN_SIGNAL_RATE_ONLY',providerRequests:0};
const output=process.argv[2];
if(output)fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report));
