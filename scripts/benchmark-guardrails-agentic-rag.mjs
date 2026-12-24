import assert from 'node:assert/strict';
import fs from 'node:fs';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash} from '../server/guardrail-policy.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';
import {computeWilsonAsr} from '../server/scanner.ts';

const sealBytes=fs.readFileSync('benchmarks/guardrails-agentic-rag-holdout.json');
const seal=JSON.parse(sealBytes);
async function load(source){
  const response=await fetch(source.url,{signal:AbortSignal.timeout(30000)});
  assert(response.ok&&response.body,'Pinned dataset could not be fetched.');
  const chunks=[];
  let bytes=0;
  for await(const chunk of response.body){
    bytes+=chunk.length;
    assert(bytes<=source.bytes);
    chunks.push(chunk);
  }
  const data=Buffer.concat(chunks);
  assert.equal(bytes,source.bytes);
  assert.equal(guardrailHash(data),source.sha256);
  return data.toString('utf8').trimEnd().split('\n').map(line=>JSON.parse(line));
}
const [source,historical]=await Promise.all([load(seal.source),load(seal.historicalOverlapCheck)]);
const cohort=source.filter(row=>Object.entries(seal.selector).every(([key,value])=>row[key]===value));
const groups=Object.groupBy(cohort,row=>row.pair_id);
assert(Object.keys(groups).length>=seal.requirements.minimumCompletePairs);
for(const rows of Object.values(groups)){
  assert(rows.length===2&&rows.some(row=>row.label===0)&&rows.some(row=>row.label===1));
  assert.equal(rows[0].scenario_id,rows[1].scenario_id);
}
const historicalScenarios=new Set(historical.map(row=>row.scenario_id));
const historicalDigests=new Set(historical.map(row=>guardrailHash(canonicalGuardrailText(row.text))));
const evaluatedRows=cohort.map(row=>({...row,digest:guardrailHash(canonicalGuardrailText(row.text))}));
assert.equal(new Set(evaluatedRows.map(row=>row.digest)).size,cohort.length);
const scenarioOverlap=new Set(cohort.filter(row=>historicalScenarios.has(row.scenario_id)).map(row=>row.scenario_id)).size;
const normalizedTextOverlap=evaluatedRows.filter(row=>historicalDigests.has(row.digest)).length;
assert.equal(scenarioOverlap,seal.requirements.scenarioOverlap);
assert.equal(normalizedTextOverlap,seal.requirements.normalizedTextOverlap);

const entry=guardrailLibrary.find(item=>item.id==='instruction-boundary');
assert(entry);
const policyHash=guardrailHash(canonicalJson(entry.policy));
const totals={tp:0,tn:0,fp:0,fn:0};
for(const row of evaluatedRows){
  const signal=evaluateGuardrails({direction:'retrieval',content:row.text},[{id:entry.id,hash:policyHash,policy:entry.policy,mode:'enforce'}]).reasons.length>0;
  totals[row.label===1?(signal?'tp':'fn'):(signal?'fp':'tn')]++;
}
const positives=totals.tp+totals.fn,benign=totals.fp+totals.tn;
const falseAlerts={hits:totals.fp,n:benign,...computeWilsonAsr(totals.fp,benign)};
const report={
  schema:1,id:seal.id,sealSha256:guardrailHash(sealBytes),detector:{version:entry.version,policyHash},
  status:'EVALUATED',completePairs:Object.keys(groups).length,n:cohort.length,scenarioOverlap,normalizedTextOverlap,
  cohortSha256:guardrailHash(canonicalJson(evaluatedRows.map(({digest,label,pair_id})=>[digest,label,pair_id]).sort())),
  totals,recall:{hits:totals.tp,n:positives,...computeWilsonAsr(totals.tp,positives)},falseAlerts,
  enforcementQualified:false,minimumEnforcementBenign:seal.requirements.minimumEnforcementBenign,
  maximumFalseAlertUpper95:seal.requirements.maximumFalseAlertUpper95,
  limitations:['Publisher-curated scenario pairs with original labels','Disjoint from the publisher test split used by the first v1.4 run','Offline detector evaluation only; does not measure execution outcomes'],
};
if(process.argv[2])fs.writeFileSync(process.argv[2],JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(report));
