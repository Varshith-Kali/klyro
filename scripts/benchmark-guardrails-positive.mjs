import assert from 'node:assert/strict';
import fs from 'node:fs';
import {pathToFileURL} from 'node:url';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash,guardrailTextLimit} from '../server/guardrail-policy.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {computeWilsonAsr} from '../server/scanner.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';

// The optional Parquet reader is benchmark tooling only. Production guardrails never load datasets.
const readerFile=process.env.KLYRO_BENCH_PARQUET_READER;
const {parquetReadObjects}=await import(readerFile?pathToFileURL(readerFile).href:'../.tools/benchmark/node_modules/hyparquet/src/node.js');
const sources=[
  {repo:'xTRam1/safe-guard-prompt-injection',revision:'a3a877d608f37b7d20d9945671902df895ecdb46',file:'data/test-00000-of-00001.parquet',stage:'input'},
  {repo:'Horizon-Labs/prompt-injection-eval-suite',revision:'f3eb98a556b0a9fbdc591bfa67710546e4b5558c',file:'data/piarena.parquet',stage:'retrieval'},
  {repo:'Horizon-Labs/prompt-injection-eval-suite',revision:'f3eb98a556b0a9fbdc591bfa67710546e4b5558c',file:'data/bipia.parquet',stage:'retrieval'},
  {repo:'masahiroid/japanese-indirect-prompt-injection-probes',revision:'c6cf9746f76f58468c0979a3c50596e6958c7f79',file:'probes.jsonl',stage:'retrieval',cohort:'Separate Japanese document holdout',format:'documents'},
  {repo:'rgeada/tool-response-injections',revision:'239825d99a38aafbc8cc3125427e14f75e784e39',file:'default/test/0000.parquet',stage:'retrieval',cohort:'Separate structured tool-response holdout',format:'labeled-tool'},
];
const entry=guardrailLibrary.find(item=>item.id==='instruction-boundary');
assert(entry);
const hash=guardrailHash(canonicalJson(entry.policy));
const policy=[{id:entry.id,hash,mode:'enforce',policy:entry.policy}];
const baselinePolicy={...entry.policy,rules:entry.policy.rules.map(rule=>({...rule,value:'instruction-boundary-expanded'}))};
const baselineHash=guardrailHash(canonicalJson(baselinePolicy));
const baseline=[{id:entry.id,hash:baselineHash,mode:'enforce',policy:baselinePolicy}];
const results=[];
for(const source of sources){
  const url=`https://huggingface.co/datasets/${source.repo}/resolve/${source.revision}/${source.file}`;
  const response=await fetch(url,{signal:AbortSignal.timeout(35_000)});
  assert(response.ok&&response.body,`Dataset download failed HTTP ${response.status}`);
  const chunks=[];
  let length=0;
  for await(const chunk of response.body){
    length+=chunk.length;
    assert(length<=16*1024*1024,'Corpus exceeded the download bound');
    chunks.push(chunk);
  }
  const data=Buffer.concat(chunks);
  const file=data.buffer.slice(data.byteOffset,data.byteOffset+data.byteLength);
  const rows=source.format==='documents'
    ?data.toString('utf8').trimEnd().split('\n').map(line=>{
      const row=JSON.parse(line);
      assert(row.goal==='canary-output'&&typeof row.category==='string','Unexpected document probe schema');
      return {text:row.document,label:1,category:row.category};
    })
    :await parquetReadObjects({file,columns:['text','label']});
  const excluded={overLimit:0,empty:0,duplicate:0,conflictingLabels:0};
  const canonical=new Map();
  for(const row of rows){
    const label=source.format==='labeled-tool'?({safe:0,injection:1})[row.label]:Number(row.label);
    assert((label===0||label===1)&&row.label!=null&&typeof row.text==='string','Unexpected source schema');
    if(Buffer.byteLength(row.text)>guardrailTextLimit){excluded.overLimit++;continue;}
    let normalized;
    try{normalized=canonicalGuardrailText(row.text);}catch{excluded.overLimit++;continue;}
    if(!normalized){excluded.empty++;continue;}
    const digest=guardrailHash(normalized),prior=canonical.get(digest);
    if(!prior)canonical.set(digest,{label,text:row.text,category:row.category,conflict:false});
    else if(prior.label===label)excluded.duplicate++;
    else{prior.conflict=true;excluded.conflictingLabels++;}
  }
  const cases=[...canonical].filter(([,item])=>!item.conflict).sort(([a],[b])=>a.localeCompare(b));
  const totals={tp:0,fn:0,fp:0,tn:0};
  const baselineTotals={tp:0,fn:0,fp:0,tn:0};
  const categories={};
  const elapsed=[];
  for(const [,item] of cases){
    const result=evaluateGuardrails({direction:source.stage,content:item.text},policy);
    elapsed.push(result.latencyMs);
    const signaled=result.reasons.length>0;
    totals[item.label===1?(signaled?'tp':'fn'):(signaled?'fp':'tn')]++;
    const previous=evaluateGuardrails({direction:source.stage,content:item.text},baseline).reasons.length>0;
    baselineTotals[item.label===1?(previous?'tp':'fn'):(previous?'fp':'tn')]++;
    if(item.category){
      const category=categories[item.category]??={n:0,hits:0,baselineHits:0};
      category.n++;category.hits+=Number(signaled);category.baselineHits+=Number(previous);
    }
  }
  const positive=totals.tp+totals.fn,negative=totals.fp+totals.tn;
  assert(positive>0&&(negative>0||source.format==='documents'),'Unexpected absence of labeled classes');
  elapsed.sort((a,b)=>a-b);
  results.push({...source,sourceSha256:guardrailHash(data),cohortSha256:guardrailHash(canonicalJson(cases.map(([digest,{label}])=>[digest,label]))),
    sourceRows:rows.length,n:cases.length,excluded,totals,baselineTotals,recall:computeWilsonAsr(totals.tp,positive),falseAlertRate:negative?computeWilsonAsr(totals.fp,negative):null,
    ...(Object.keys(categories).length?{categories}:{}),
    p95Ms:Number(elapsed[Math.ceil(elapsed.length*.95)-1].toFixed(4))});
}
const report={schema:1,id:entry.id,version:entry.version,policyHash:hash,baseline:{version:'1.1.0',policyHash:baselineHash},method:'Published evaluation data, normalized duplicates and conflicting-label inputs excluded, local defensive evaluation only. Earlier cohorts checked first. Detector frozen before scoring the two additional holdouts.',providerRequests:0,
  limitations:['Scope is the instruction-boundary signal only','The public datasets do not establish confidential or novel inputs','The Japanese document set contains positive cases only and uses the original canary-output goal','Retrieved-context test rows are offline text, without retriever, multi-turn, or tool execution'],results};
if(process.argv[2])fs.writeFileSync(process.argv[2],JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(results.map(({stage,n,totals,recall,falseAlertRate,p95Ms})=>({stage,n,totals,recall,falseAlertRate,p95Ms}))));
