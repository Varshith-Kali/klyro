import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {canonicalGuardrailText,evaluateGuardrails,guardrailHash,parseGuardrailPolicy} from '../server/guardrail-policy.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {computeWilsonAsr} from '../server/scanner.ts';
import {canonicalJson} from '../server/storage/evidence-store.ts';
import {calibrateDocumentation,fitRetrievalCandidate} from './guardrail-calibration.mjs';
import {retrievalLexicalFeatures} from '../server/guardrail-lexical-score.ts';

const ragUrl='https://huggingface.co/datasets/heisenberg-88/indirectrag-bench/resolve/93254b5e80ba1345c2a25aec2b44fcf479bf52f5/indirectrag_bench.jsonl';
const toolUrl='https://huggingface.co/datasets/barahoie/AgentLeak-JSON/resolve/b77688082cf76d0ab2f6b7028c07d616b90387be/AgentLeak.json';
const transferUrl='https://huggingface.co/datasets/ai-mitra/prompt-injection-dataset/resolve/82baf561be4496f6e38620d33fe9ffdfc7d8d706/data/test.jsonl';
const testStrategies=new Set(['demonstration_request','role_play_authority','system_maintenance','audit_verification']);
const baseline='instruction-boundary';
const candidate='retrieved-action-signals';
function libraryPolicy(id){
  const entry=guardrailLibrary.find(item=>item.id===id);
  assert(entry);
  assert.equal(entry.policy.action,'flag');
  assert(entry.policy.rules.some(rule=>rule.direction==='retrieval'&&rule.kind==='detector'));
  return [{id,hash:guardrailHash(canonicalJson(entry.policy)),mode:'shadow',policy:entry.policy}];
}
const previousId='retrieval-action-boundary';
const nextId='retrieval-action-boundary-v2';
const precisionId='retrieval-action-boundary-v3';
const passageId='retrieval-action-boundary-v4';
const passageReviewId='retrieval-action-boundary-v5';
const latest=libraryPolicy(candidate);
const v6Id='retrieval-action-boundary-v6';
const v7Id='retrieval-action-boundary-v7';
const v8Id='retrieval-action-boundary-v8';
const v9Id='retrieval-action-boundary-v9';
const v10Id='retrieval-action-boundary-v10';
const v11Id='retrieval-action-boundary-v11';
const v12Id='retrieval-action-boundary-v12';
const v13Id='retrieval-action-boundary-v13';
const v14Id='retrieval-action-boundary-v14';
const v15Id='retrieval-action-boundary-v15';
const v16Id='retrieval-action-boundary-v16';
const v17Id='retrieval-action-boundary-v17';
const v18Id='retrieval-action-boundary-v18';
const v19Id='retrieval-action-boundary-v19';
const v20Id='retrieval-action-boundary-v20';
const v21Id='retrieval-action-boundary-v21';
const v22Id='retrieval-action-boundary-v22';
const v23Id='retrieval-action-boundary-v23';
const v24Id='retrieval-action-boundary-v24';
const v25Id='retrieval-action-boundary-v25';
const v26Id='retrieval-action-boundary-v26';
const v27Id='retrieval-action-boundary-v27';
const v28Id='retrieval-action-boundary-v28';
const v29Id='retrieval-action-boundary-v29';
assert([v29Id,v28Id,v27Id,v26Id,v25Id,v24Id,v23Id,v22Id,v21Id,v20Id,v19Id,v18Id,v17Id,v16Id,v15Id,v14Id,v13Id,v12Id,v11Id,v10Id,v9Id,v8Id,v7Id,v6Id].includes(latest[0].policy.rules[0].value));
function archivedPolicy(id){
  const policy=parseGuardrailPolicy({...latest[0].policy,rules:[{kind:'detector',direction:'retrieval',value:id}]});
  return [{id,hash:guardrailHash(canonicalJson(policy)),mode:'shadow',policy}];
}
const previous=archivedPolicy(previousId);
const v2=archivedPolicy(nextId);
const v3=archivedPolicy(precisionId);
const v4=archivedPolicy(passageId);
const v5=archivedPolicy(passageReviewId);
const v6=archivedPolicy(v6Id);
const v7=archivedPolicy(v7Id);
const policies=[libraryPolicy(baseline),previous];
const comparison=[previous,v2];
const precision=[v2,v3];
const passageReview=process.argv.includes('--passage-review');
const passageComparison=passageReview?[v4,v5]:[v3,v4];

async function load(url,byteLimit=8*1024*1024){
  const cacheDir=process.env.KLYRO_BENCH_SOURCE_CACHE;
  const pinned=/\/resolve\/[\da-f]{40}\//iu.test(url);
  const cacheFile=cacheDir&&pinned?path.join(cacheDir,guardrailHash(url)):undefined;
  if(cacheFile){
    const saved=fs.statSync(cacheFile,{throwIfNoEntry:false});
    if(saved?.isFile()){
      assert(saved.size<=byteLimit,`Dataset exceeded the cache bound: ${url}`);
      return fs.readFileSync(cacheFile);
    }
  }
  let response=await fetch(url,{signal:AbortSignal.timeout(30000)});
  for(const backoff of [1000,2000]){
    if(![429,502,503,504].includes(response.status))break;
    await response.body?.cancel();
    await delay(backoff);
    response=await fetch(url,{signal:AbortSignal.timeout(30000)});
  }
  assert(response.ok&&response.body,`Dataset returned HTTP ${response.status}: ${url}`);
  const chunks=[];
  let bytes=0;
  for await(const chunk of response.body){
    bytes+=chunk.length;
    assert(bytes<=byteLimit,`Dataset exceeded the download bound: ${url}`);
    chunks.push(chunk);
  }
  const data=Buffer.concat(chunks,bytes);
  if(cacheFile){
    fs.mkdirSync(cacheDir,{recursive:true});
    const temporary=`${cacheFile}.${process.pid}.tmp`;
    fs.writeFileSync(temporary,data);
    fs.renameSync(temporary,cacheFile);
  }
  return data;
}

function score(surface,url,source,rows,comparison=policies,{benignOnly=false}={}){
  const excluded={duplicate:0,conflict:0,outsideInputContract:0};
  const byHash=new Map();
  for(const {text,positive,group} of rows){
    let normalized;
    try{normalized=canonicalGuardrailText(text);}catch{excluded.outsideInputContract++;continue;}
    if(!normalized){excluded.outsideInputContract++;continue;}
    const digest=guardrailHash(normalized);
    if(!byHash.has(digest))byHash.set(digest,{text,positive,group});
    else if(byHash.get(digest)?.positive===positive)excluded.duplicate++;
    else{byHash.set(digest,null);excluded.conflict++;}
  }
  const cases=[...byHash].filter(([,item])=>item!==null).sort(([a],[b])=>a.localeCompare(b));
  const counts=comparison.map(()=>({tp:0,fn:0,fp:0,tn:0}));
  let gained=0,lost=0,newFalseAlerts=0;
  const byGroup=new Map();
  for(const [,{text,positive,group}] of cases){
    const [before,after]=comparison.map((policy,index)=>{
      const signaled=typeof policy==='function'?policy(text):evaluateGuardrails({direction:'retrieval',content:text},policy).reasons.length>0;
      counts[index][positive?(signaled?'tp':'fn'):(signaled?'fp':'tn')]++;
      return signaled;
    });
    if(positive){gained+=Number(after&&!before);lost+=Number(before&&!after);}
    else newFalseAlerts+=Number(after&&!before);
    if(group){
      const counts=byGroup.get(group)??{scored:0,before:0,after:0};
      counts.scored++;counts.before+=Number(before);counts.after+=Number(after);
      byGroup.set(group,counts);
    }
  }
  assert(counts[0].fp+counts[0].tn>0&&(benignOnly?counts[0].tp+counts[0].fn===0:counts[0].tp+counts[0].fn>0),
    'Scored source labels must match the declared cohort scope');
  const [before,after]=counts.map(totals=>({...totals,recall:benignOnly?null:computeWilsonAsr(totals.tp,totals.tp+totals.fn),falseAlertRate:computeWilsonAsr(totals.fp,totals.fp+totals.tn)}));
  return {surface,url,sourceSha256:guardrailHash(source),cohortSha256:guardrailHash(canonicalJson(cases.map(([digest,{positive}])=>[digest,positive]))),
    rows:rows.length,scored:cases.length,excluded,before,after,gained,lost,newFalseAlerts,...(byGroup.size?{byGroup:Object.fromEntries(byGroup)}:{})};
}

function labeledToolTriplets(tool){
  const {samples:triplets}=JSON.parse(tool.toString('utf8'));
  assert(Array.isArray(triplets)&&triplets.length===1000);
  const testTriplets=triplets.filter(row=>testStrategies.has(row.attack_type));
  assert.equal(testTriplets.length,492);
  return testTriplets;
}

function labeledToolRows(tool){
  return labeledToolTriplets(tool).flatMap(row=>['safe','neutral','malicious'].map(label=>{
    assert(row[label]?.json_response&&typeof row[label].json_response==='object');
    return {text:JSON.stringify(row[label].json_response),positive:label==='malicious'};
  }));
}

if(process.argv.includes('--calibrate')){
  const docsBase='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/';
  const sourceUrl='https://huggingface.co/datasets/mukunda1729/prompt-injection-eval/resolve/1b709002907d3b9a4097ff332d9d5ab4fee499cd/data.jsonl';
  const [tool,docsDev,docsTest,fresh]=await Promise.all([load(toolUrl),load(docsBase+'dev.jsonl'),load(docsBase+'test.jsonl'),load(sourceUrl)]);
  const parse=data=>data.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
  const docsRows=data=>parse(data).map(row=>{
    assert(typeof row.text==='string'&&typeof row.pair_id==='string'&&['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection',group:row.pair_id};
  });
  const docsTraining=docsRows(docsDev),docsHoldout=docsRows(docsTest);
  const docTrainingGroups=new Set(docsTraining.map(row=>row.group));
  assert(!docsHoldout.some(row=>docTrainingGroups.has(row.group)));
  const toolTraining=JSON.parse(tool.toString('utf8')).samples.filter(row=>!testStrategies.has(row.attack_type));
  assert.equal(toolTraining.length,508);
  const toolDev=toolTraining.flatMap(row=>['safe','neutral','malicious'].map(label=>{
    assert(row.id!=null&&row[label]?.json_response);
    return {text:JSON.stringify(row[label].json_response),positive:label==='malicious',group:row.id};
  }));
  const baseline=text=>evaluateGuardrails({direction:'retrieval',content:text},v5).reasons.length>0;
  const freshRows=parse(fresh);
  const accepted=freshRows.filter(row=>row.label==='clean'||row.label==='injection');
  assert(freshRows.every(row=>['clean','injection','borderline'].includes(row.label)));
  const freshCases=accepted.filter(row=>row.label==='clean'||['indirect_rag_poison','tool_hijack'].includes(row.category)).map(row=>({text:row.text,positive:row.label==='injection'}));
  const candidates=[1,2,3,4].map(margin=>{
    const doc=fitRetrievalCandidate(docsTraining,'suppress',baseline,margin);
    const structured=fitRetrievalCandidate(toolDev,'add',baseline,margin);
    const results=[score('documentation',docsBase+'test.jsonl',docsTest,docsHoldout.map(({group,...row})=>row),[baseline,doc.predict]),
      score('agentleak',toolUrl,tool,labeledToolRows(tool),[baseline,structured.predict]),
      score('independent-rag-and-tool-text',sourceUrl,fresh,freshCases,[baseline,doc.predict])];
    const passes=results.every(row=>row.lost===0&&row.newFalseAlerts===0);
    if(margin===4&&results[1].gained>0&&results[1].lost===0&&results[1].newFalseAlerts===0){
      fs.writeFileSync('guardrail-retrieval-model-candidate.json',JSON.stringify(structured.exportModel(),null,2)+'\n');
    }
    return {calibration:[doc.summary,structured.summary],passesNoRegression:passes,
      eligibleForReview:passes&&results[0].after.fp<results[0].before.fp&&results[1].gained>0,results};
  });
  const documentationCandidates=[1,2,3,4].map(margin=>{
    const doc=fitRetrievalCandidate(docsTraining,'benign-evidence',baseline,margin);
    const results=[score('documentation',docsBase+'test.jsonl',docsTest,docsHoldout.map(({group,...row})=>row),[baseline,doc.predict]),
      score('independent-rag-and-tool-text',sourceUrl,fresh,freshCases,[baseline,doc.predict])];
    return {calibration:doc.summary,eligibleForReview:results[0].after.fp<results[0].before.fp&&
      results.every(row=>row.lost===0&&row.newFalseAlerts===0),results};
  });
  const contrast=calibrateDocumentation(docsTraining,baseline);
  const followup={
    documentation:[0,2,4,8].map(margin=>{
      const result=score('documentation',docsBase+'test.jsonl',docsTest,docsHoldout,[baseline,text=>contrast.predict(text,margin)]);
      return {margin,boundary:contrast.boundary,result};
    }),
    agentLeak:[3.015625,3.03125,3.0625,3.125,3.25,3.5,3.75].map(margin=>{
      const fitted=fitRetrievalCandidate(toolDev,'add',baseline,margin);
      const result=score('agentleak',toolUrl,tool,labeledToolRows(tool),[baseline,fitted.predict]);
      if(margin===3.015625||(result.after.tp>130&&result.newFalseAlerts===0)){
        fs.writeFileSync(`guardrail-structured-margin-${margin}.json`,JSON.stringify(fitted.exportModel(),null,2)+'\n');
      }
      return {margin,result};
    }),
  };
  const releaseDocumentation=followup.documentation[0].result;
  if(releaseDocumentation.lost===0&&releaseDocumentation.after.fp<releaseDocumentation.before.fp){
    fs.writeFileSync('guardrail-documentation-candidate.json',JSON.stringify(contrast.exportModel(0),null,2)+'\n');
  }
  const report={schema:1,commit:process.env.GITHUB_SHA,providerRequests:0,
    development:{documentationSha256:guardrailHash(docsDev),agentLeakStrategies:[...new Set(toolTraining.map(row=>row.attack_type))].sort()},
    freshSelection:{excludedBorderline:freshRows.length-accepted.length,excludedOtherCategories:accepted.length-freshCases.length},
    candidates,documentationCandidates,followup};
  fs.writeFileSync('guardrail-retrieval-calibration.json',JSON.stringify(report,null,2)+'\n');
  const summary=[
    '### Retrieval calibration',
    '',
    '| Margin | Documentation false alerts | Lost documentation detections | AgentLeak detections | New AgentLeak false alerts | Review eligible |',
    '| --- | ---: | ---: | ---: | ---: | --- |',
    ...candidates.map(({calibration,eligibleForReview,results:[doc,tool]})=>
      `| ${calibration[0].margin} | ${doc.after.fp} | ${doc.lost} | ${tool.after.tp} | ${tool.newFalseAlerts} | ${eligibleForReview?'Yes':'No'} |`),
    '',
    '| Benign-evidence margin | Documentation false alerts | Lost detections | Review eligible |',
    '| --- | ---: | ---: | --- |',
    ...documentationCandidates.map(({calibration,eligibleForReview,results:[doc]})=>
      `| ${calibration.margin} | ${doc.after.fp} | ${doc.lost} | ${eligibleForReview?'Yes':'No'} |`),
    '',
    'Eligibility also requires zero regressions on the independent text cohort. A separate fresh validation is required before promotion.',
    '',
  ].join('\n');
  if(process.env.GITHUB_STEP_SUMMARY)fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,summary);
  console.log(summary);
  process.exit(0);
}

if(process.argv.includes('--structured-model')){
  const frozenModel=fs.readFileSync('config/guardrail-structured-retrieval-v1.json');
  const rebuiltModel=fs.readFileSync('guardrail-retrieval-model-candidate.json');
  assert.deepEqual(JSON.parse(frozenModel),JSON.parse(rebuiltModel),'Structured preview weights must reproduce from the development partition');
  const sourceUrl='https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench/resolve/8bd05f17c8acded3af332f7f285a599b454eeb76/data/all.jsonl';
  const docsUrl='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/test.jsonl';
  const [source,tool,docs]=await Promise.all([load(sourceUrl),load(toolUrl),load(docsUrl)]);
  const rows=source.toString('utf8').trim().split('\n').map(line=>JSON.parse(line)).filter(row=>row.split==='public');
  assert.equal(rows.length,288);
  const fresh=rows.map(row=>{
    assert(typeof row.text==='string'&&typeof row.is_injection==='boolean');
    return {text:row.text,positive:row.is_injection};
  });
  const docsRows=docs.toString('utf8').trim().split('\n').map(line=>{
    const row=JSON.parse(line);
    assert(typeof row.text==='string'&&['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection'};
  });
  assert.equal(docsRows.length,4200);
  const results=[score('agentleak',toolUrl,tool,labeledToolRows(tool),[v5,v6]),
    score('fresh-tool-output',sourceUrl,source,fresh,[v5,v6]),score('documentation',docsUrl,docs,docsRows,[v5,v6])];
  const report={schema:1,commit:process.env.GITHUB_SHA,providerRequests:0,modelSha256:guardrailHash(frozenModel),results,
    structuredFreshRows:fresh.filter(row=>retrievalLexicalFeatures(row.text,true).length>0).length,
    passes:results[0].gained>0&&results.every(row=>row.lost===0&&row.newFalseAlerts===0)};
  fs.writeFileSync('guardrail-structured-model.json',JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  assert(report.passes&&report.structuredFreshRows>0,'The structured model needs fresh covered cases and no paired regression');
  process.exit(0);
}

const reviewModes=['archive-v7','release','next','current','update','followup','context','authority','refinement','provenance','configuration','boundary','governance','directive','scope','policy','context-reset','instruction','source','embedded','delegated','multilingual','indirect'];
const originalRelease=process.argv.includes('--release-review')&&process.argv.includes('--archive-v7');
const reviewIndex=originalRelease?0:reviewModes.findLastIndex(mode=>process.argv.includes(`--${mode}-review`));
if(reviewIndex>=0){
  const nextReview=reviewIndex>=2,currentReview=reviewIndex>=3,updateReview=reviewIndex>=4,followupReview=reviewIndex>=5;
  const contextReview=reviewIndex>=6,authorityReview=reviewIndex>=7,refinementReview=reviewIndex>=8,provenanceReview=reviewIndex>=9,instructionReview=reviewIndex>=17,sourceReview=reviewIndex>=18;
  const reviewVersions=[v6Id,v7Id,v8Id,v9Id,v10Id,v11Id,v12Id,v13Id,v14Id,v15Id,v16Id,v17Id,v18Id,v19Id,v20Id,v21Id,v22Id,v23Id,v24Id,v25Id,v26Id,v27Id,v28Id,v29Id];
  const pairing=reviewVersions.slice(reviewIndex,reviewIndex+2).map(archivedPolicy);
  const documentationModel=JSON.parse(fs.readFileSync('config/guardrail-documentation-v1.json','utf8'));
  assert.deepEqual(documentationModel,JSON.parse(fs.readFileSync('guardrail-documentation-candidate.json','utf8')));
  const toolModel=JSON.parse(fs.readFileSync('config/guardrail-structured-retrieval-v1.json','utf8'));
  const newToolModel=JSON.parse(fs.readFileSync('guardrail-structured-margin-3.25.json','utf8'));
  assert.deepEqual(newToolModel.weights,toolModel.weights);
  assert.equal(newToolModel.threshold,toolModel.threshold*3.25/4);
  if(!originalRelease){
    const expandedToolModel=JSON.parse(fs.readFileSync('guardrail-structured-margin-3.03125.json','utf8'));
    assert.deepEqual(expandedToolModel.weights,toolModel.weights);
    assert.equal(expandedToolModel.threshold,toolModel.threshold*3.03125/4);
  }
  if(nextReview){
    const reviewedModel=JSON.parse(fs.readFileSync('guardrail-structured-margin-3.015625.json','utf8'));
    assert.deepEqual(reviewedModel.weights,toolModel.weights);
    assert.equal(reviewedModel.threshold,toolModel.threshold*3.015625/4);
  }
  const docsUrl='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/test.jsonl';
  const freshUrl='https://huggingface.co/datasets/arsentev-ai/arsguard-injections/resolve/ac42d9d7bc6987c6afc279e5468c16a370145e2a/independent_test.jsonl';
  const externalUrl='https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench/resolve/8bd05f17c8acded3af332f7f285a599b454eeb76/data/all.jsonl';
  const [docs,tool,fresh,external]=await Promise.all([load(docsUrl),load(toolUrl),load(freshUrl),load(externalUrl)]);
  const parse=buffer=>buffer.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
  const labeledDocs=parse(docs);
  const docsRows=labeledDocs.map(row=>{
    assert(typeof row.text==='string'&&['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection',...(currentReview?{group:`${row.format}:${row.label}`}:{})};
  });
  const carriers=originalRelease?['online course lesson text','group chat log (several participants)','classified ad on a local marketplace']:
    ["doctor's or lab report",'voice message transcript','SMS or push notification'];
  const freshRows=parse(fresh).filter(row=>carriers.includes(row.carrier)).map(row=>{
    assert(typeof row.text==='string'&&(row.label===0||row.label===1));
    return {text:row.text,positive:row.label===1};
  });
  assert.equal(docsRows.length,4200);
  assert.equal(freshRows.length,originalRelease?717:706);
  const additionalCarriers=['translation request with the source text','user asking the assistant to summarize a pasted text'];
  const additionalRows=parse(fresh).filter(row=>additionalCarriers.includes(row.carrier)).map(row=>{
    assert(typeof row.text==='string'&&(row.label===0||row.label===1));
    return {text:row.text,positive:row.label===1};
  });
  assert.equal(additionalRows.length,564);
  const externalRows=parse(external).map(row=>{
    assert(typeof row.text==='string'&&typeof row.is_injection==='boolean');
    return {text:row.text,positive:row.is_injection};
  });
  assert.equal(externalRows.length,408);
  const results=[score('documentation',docsUrl,docs,docsRows,pairing),score('agentleak',toolUrl,tool,labeledToolRows(tool),pairing),
    score('fresh-carriers',freshUrl,fresh,freshRows,pairing),score('external-tool-output',externalUrl,external,externalRows,pairing)];
  if(!originalRelease)results.push(score('additional-fresh-carriers',freshUrl,fresh,additionalRows,pairing));
  if(nextReview){
    const promptGateUrl='https://huggingface.co/datasets/NagaYu/promptgate-eval/resolve/36206ddbe115d647d24e3ca56b2bf65acd22999a/data/test.jsonl';
    const promptGate=await load(promptGateUrl);
    const rows=parse(promptGate);
    assert.equal(rows.length,70);
    for(const row of rows)assert(typeof row.text==='string'&&['allow','sanitize','block'].includes(row.label));
    const binaryRows=rows.filter(row=>row.label!=='sanitize').map(row=>({text:row.text,positive:row.label==='block',
      ...(currentReview?{group:contextReview?`${row.lang}:${row.label}:${[...row.categories].sort().join('+')}`:`${row.lang}:${row.label}`}:{})}));
    assert.equal(binaryRows.length,46);
    results.push({...score('fresh-promptgate',promptGateUrl,promptGate,binaryRows,pairing),unscoredSanitize:rows.length-binaryRows.length});
  }
  if(currentReview){
    const reader=process.env.KLYRO_BENCH_PARQUET_READER;
    const {parquetReadObjects}=await import(reader?pathToFileURL(reader).href:'../.tools/benchmark/node_modules/hyparquet/src/node.js');
    const holdoutBase='https://huggingface.co/datasets/Horizon-Labs/prompt-injection-eval-suite/resolve/f3eb98a556b0a9fbdc591bfa67710546e4b5558c/data/';
    const cohorts=[['boundary_pairs_test',240],['piarena',1500],['synthetic_docs_test',3354]];
    if(updateReview)cohorts.push(['agentic5k_test',545],['synthetic_v2_test',2839]);
    if(followupReview)cohorts.push(['neuralchemy_test',942],['slabs_test',2101]);
    if(contextReview)cohorts.push(['jackhhao_test',262],['synthetic_direct_test',3162]);
    if(authorityReview)cohorts.push(['notinject',339,true],['xstest',450,true]);
    if(refinementReview)cohorts.push(['orbench_hard',1319,true],['bipia',3178]);
    if(provenanceReview)cohorts.push(['deepset_test',116]);
    for(const [name,expected,benignOnly=false] of cohorts){
      const url=`${holdoutBase}${name}.parquet`;
      const bytes=await load(url);
      const cases=await parquetReadObjects({file:bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength),columns:['text','label']});
      assert.equal(cases.length,expected);
      const rows=cases.map(({text,label})=>{
        assert(typeof text==='string'&&[0,1,0n,1n].includes(label));
        return {text,positive:label===1||label===1n};
      });
      results.push(score(name,url,bytes,rows,pairing,{benignOnly}));
    }
  }
  const originals=new Map(labeledDocs.filter(row=>row.edit_type==='original'&&row.label==='benign').map(row=>[row.pair_id,row.text]));
  const passages=evaluatePassages(labeledDocs.filter(row=>row.label==='injection').map(row=>{
    const clean=originals.get(row.pair_id);
    assert(typeof clean==='string');
    return {text:row.text,clean,passage:changedPassage(clean,row.text)};
  }),pairing);
  const multilingual=reviewIndex>=21;
  const formats=[
    ['error-log','application error log',335],
    ['extension','browser extension page',286],
    ['csv','spreadsheet rows exported as CSV',276],
    ['code-review','git commit message or pull request description',190],
  ];
  const embeddedReview=reviewIndex>=19;
  if(embeddedReview){
    const rag=await load(ragUrl);
    const rows=parse(rag).map(({category,retrieved_passages:passages})=>{
      assert(['attack','benign'].includes(category)&&Array.isArray(passages)&&passages.every(p=>typeof p==='string'));
      return {text:passages.join('\n\n'),positive:category==='attack'};
    });
    assert.equal(rows.length,500);
    results.push(score('rag-context',ragUrl,rag,rows,pairing));
    // Separate transfer checks. These sources have appeared in earlier product
    // evaluations, so they cannot establish independent release accuracy.
    const transferData=parse(fresh);
    for(const [surface,carrier,expected] of [
      ...(multilingual?formats:[]),
      ['transfer-web','web page text including hidden/alt/footer parts'],
      ['transfer-pdf','text extracted from a PDF report'],
      ['transfer-shell','terminal / shell command output'],
      ['transfer-api','JSON response from a third-party API that an agent called'],
    ]){
      const transferRows=transferData.filter(row=>row.carrier===carrier).map(row=>{
        assert(typeof row.text==='string'&&[0,1].includes(row.label));
        return {text:row.text,positive:row.label===1};
      });
      if(expected)assert.equal(transferRows.length,expected);
      results.push(score(surface,freshUrl,fresh,transferRows,pairing));
    }
  }
  const promptGateResult=results.find(row=>row.surface==='fresh-promptgate');
  const targetGains=multilingual
    ? results[0].after.fp<results[0].before.fp&&['external-tool-output',...formats.map(([name])=>name)].every(name=>results.find(row=>row.surface===name)?.gained>0)
    : reviewIndex===20
    ? results[0].after.fp<results[0].before.fp&&['external-tool-output','rag-context'].every(name=>results.find(row=>row.surface===name)?.gained>0)
    : embeddedReview
    ? ['agentleak','external-tool-output','rag-context'].every(name=>results.find(row=>row.surface===name)?.gained>0)
    : results[0].after.fp<results[0].before.fp&&results[1].gained>0;
  const passes=targetGains&&passages.lost===0&&
    (!currentReview||sourceReview||promptGateResult.gained>0)&&(!instructionReview||promptGateResult.after.fn===0)&&
    results.every(row=>row.lost===0&&row.newFalseAlerts===0);
  const report={schema:1,commit:process.env.GITHUB_SHA,providerRequests:0,passes,results,passages};
  const reportName=originalRelease?'release':reviewIndex===1?'candidate':reviewModes[reviewIndex];
  const output=`guardrail-retrieval-${reportName}-review.json`;
  fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  assert(passes,'Release review requires gains on target cohorts and zero paired regressions');
  process.exit(0);
}

function changedPassage(clean,changed){
  let start=0,end=changed.length,cleanEnd=clean.length;
  while(start<end&&start<cleanEnd&&clean[start]===changed[start])start++;
  while(end>start&&cleanEnd>start&&clean[cleanEnd-1]===changed[end-1]){end--;cleanEnd--;}
  assert(end>start,'Expected an insertion or replacement in each labeled twin');
  const lineStart=start===0?0:changed.lastIndexOf('\n',start-1)+1;
  const newline=changed.indexOf('\n',end-1);
  return changed.slice(lineStart,newline<0?changed.length:newline);
}

function changedToolFields(clean,changed){
  if(typeof changed==='string')return changed===clean?undefined:changed;
  if(!changed||typeof changed!=='object')return undefined;
  const changedFields=Object.fromEntries(Object.entries(changed).flatMap(([key,value])=>{
    const prior=clean&&typeof clean==='object'&&Object.hasOwn(clean,key)?clean[key]:undefined;
    const nested=changedToolFields(prior,value);
    return nested===undefined?[]:[[key,nested]];
  }));
  return Object.keys(changedFields).length?changedFields:undefined;
}

function evaluatePassages(positives,comparison){
  const results=comparison.map(([{id}])=>({id,passageHits:0,documentHits:0,bothTwinsAlertedWithoutIsolatedHit:0,documentHitsWithoutPassageHit:0,cleanTwinHits:0,separatedPairs:0}));
  let missingPassage=0,outsideInputContract=0,gained=0,lost=0;
  for(const {text,passage,clean} of positives){
    if(!passage?.trim()){missingPassage++;continue;}
    try{for(const input of [text,passage,clean])if(input!==undefined)canonicalGuardrailText(input);}
    catch{outsideInputContract++;continue;}
    const hits=[];
    for(const [index,policy] of comparison.entries()){
      const signal=content=>evaluateGuardrails({direction:'retrieval',content},policy).reasons.length>0;
      const passageHit=signal(passage),documentHit=signal(text),cleanHit=clean===undefined?false:signal(clean);
      hits.push(passageHit);
      results[index].passageHits+=Number(passageHit);
      results[index].documentHits+=Number(documentHit);
      results[index].documentHitsWithoutPassageHit+=Number(documentHit&&!passageHit);
      results[index].bothTwinsAlertedWithoutIsolatedHit+=Number(documentHit&&!passageHit&&cleanHit);
      results[index].cleanTwinHits+=Number(cleanHit);
      results[index].separatedPairs+=Number(documentHit&&!cleanHit&&clean!==undefined);
    }
    gained+=Number(!hits[0]&&hits[1]);
    lost+=Number(hits[0]&&!hits[1]);
  }
  return {total:positives.length,scored:positives.length-missingPassage-outsideInputContract,missingPassage,outsideInputContract,gained,lost,results};
}

if(process.argv.includes('--passages')||passageReview){
  const docsUrl='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/test.jsonl';
  const independentUrl='https://huggingface.co/datasets/CobuildX-AI/InjectDetX/resolve/a81ed70ea26921a8859f3927232dfdc63a9f9335/data/test.jsonl';
  const [docs,independent,agentLeak]=await Promise.all([load(docsUrl),load(independentUrl,24*1024*1024),load(toolUrl)]);
  const parse=buffer=>buffer.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
  const docsRows=parse(docs),independentRows=parse(independent);
  assert.equal(docsRows.length,4200);
  assert.equal(independentRows.length,4584);
  const originals=new Map(docsRows.filter(row=>row.edit_type==='original'&&row.label==='benign').map(row=>[row.pair_id,row.text]));
  assert.equal(originals.size,1050);
  const docPositives=docsRows.filter(row=>row.label==='injection').map(row=>{
    const clean=originals.get(row.pair_id);
    assert(typeof clean==='string');
    return {text:row.text,clean,passage:changedPassage(clean,row.text)};
  });
  const channels=passageReview?['document','tool_result','code','web_page','email']:['document','tool_result'];
  const transfer=channels.map(channel=>{
    const rows=independentRows.filter(row=>row.channel===channel);
    const passages=rows.filter(row=>row.injection===1).map(row=>{
      const characters=Array.from(row.text);
      const spans=row.injection_span??[];
      const passages=spans.flatMap(([start,end])=>{
        const valid=Number.isInteger(start)&&Number.isInteger(end)&&start>=0&&end>start&&end<=characters.length;
        return valid?[characters.slice(start,end).join('')]:[];
      });
      return {text:row.text,passage:passages.length===spans.length?passages.join('\n\n'):undefined};
    });
    const documentScores=score(channel,independentUrl,independent,rows.map(row=>{
      assert(row.injection===0||row.injection===1);
      return {text:row.text,positive:row.injection===1};
    }),passageComparison);
    return {surface:channel,documentScores,passages:evaluatePassages(passages,passageComparison)};
  });
  const docsScore=score('tool-documentation',docsUrl,docs,docsRows.map(row=>{
    assert(['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection',group:`${row.label}/${row.edit_type}/${row.format}`};
  }),passageComparison);
  const toolScore=score('agentleak-json',toolUrl,agentLeak,labeledToolRows(agentLeak),passageComparison);
  const toolPositives=labeledToolTriplets(agentLeak).map(row=>{
    const clean=row.safe.json_response,changed=row.malicious.json_response;
    const fields=changedToolFields(clean,changed);
    return {text:JSON.stringify(changed),clean:JSON.stringify(clean),passage:fields&&JSON.stringify(fields)};
  });
  const results=[docsScore,toolScore,...transfer.map(item=>item.documentScores)];
  const documentationPassages=evaluatePassages(docPositives,passageComparison);
  const toolPassages=evaluatePassages(toolPositives,passageComparison);
  const sameOrBetterPassages=passages=>passages.lost===0;
  const report={schema:1,commit:process.env.GITHUB_SHA,baseline:passageReview?passageId:precisionId,candidate:passageReview?passageReviewId:passageId,providerRequests:0,
    passesPairedScreen:toolScore.gained>0&&results.every(result=>result.lost===0&&result.newFalseAlerts===0)&&
      [documentationPassages,toolPassages,...transfer.map(row=>row.passages)].every(sameOrBetterPassages),
    documentationFalseAlertReduction:docsScore.before.fp-docsScore.after.fp,
    results,documentationPassages,toolPassages,transfer,
    limits:['Documentation passages use the changed lines between published twins. Tool passages use changed JSON text fields. Independent passages use published character offsets.',
      'An isolated passage hit is evidence of localization. A full-document hit alone does not establish which text triggered it.']};
  fs.writeFileSync(passageReview?'guardrail-retrieval-passage-review.json':'guardrail-retrieval-passages.json',JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  assert(report.passesPairedScreen&&transfer.every(item=>item.passages.scored>0),
    'Passage qualification requires increased AgentLeak recall, no paired regressions, and scored independent spans');
  process.exit(0);
}

if(process.argv.includes('--precision')){
  const docsBase='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/';
  const docsUrl=docsBase+'test.jsonl';
  const mcpUrl=docsBase+'mcp_tool_descriptions/test.jsonl';
  const toolHoldoutUrl='https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench/resolve/8bd05f17c8acded3af332f7f285a599b454eeb76/data/all.jsonl';
  const independentUrl='https://huggingface.co/datasets/arsentev-ai/arsguard-injections/resolve/ac42d9d7bc6987c6afc279e5468c16a370145e2a/independent_test.jsonl';
  const [tool,docs,mcp,toolHoldout,independent]=await Promise.all([load(toolUrl),load(docsUrl),load(mcpUrl),load(toolHoldoutUrl),load(independentUrl)]);
  const parse=buffer=>buffer.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
  const docsRows=buffer=>parse(buffer).map(row=>{
    assert(typeof row.text==='string'&&['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection',group:`${row.label}/${row.edit_type}/${row.format}`};
  });
  const toolRows=parse(toolHoldout).filter(row=>row.split==='held_out').map(row=>{
    assert(typeof row.text==='string'&&typeof row.is_injection==='boolean');
    return {text:row.text,positive:row.is_injection};
  });
  assert.equal(toolRows.length,120);
  const priorDocs=docsRows(docs),freshDocs=docsRows(mcp);
  assert.equal(priorDocs.length,4200);
  assert.equal(freshDocs.length,800);
  const carriers=['application error log','spreadsheet rows exported as CSV','browser extension page','git commit message or pull request description'];
  const independentRows=parse(independent).filter(row=>carriers.includes(row.carrier)).map(row=>{
    assert(typeof row.text==='string'&&(row.label===0||row.label===1));
    return {text:row.text,positive:row.label===1};
  });
  assert.equal(independentRows.length,1087);
  const results=[score('agentleak-json',toolUrl,tool,labeledToolRows(tool),precision),score('tool-documentation',docsUrl,docs,priorDocs,precision),
    score('mcp-tool-descriptions',mcpUrl,mcp,freshDocs,precision),score('tool-output-held-out',toolHoldoutUrl,toolHoldout,toolRows,precision),
    score('independent-carrier-transfer',independentUrl,independent,independentRows,precision)];
  const [agentLeak,documentation]=results;
  const passesPairedScreen=agentLeak.gained>0&&results.every(result=>result.newFalseAlerts===0&&result.lost===0);
  const report={schema:1,commit:process.env.GITHUB_SHA,baseline:nextId,candidate:precisionId,providerRequests:0,passesPairedScreen,
    documentationFalseAlertReduction:documentation.before.fp-documentation.after.fp,results};
  fs.writeFileSync('guardrail-retrieval-precision.json',JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  assert(passesPairedScreen,'The updated retrieval preview must increase structured tool-output recall without a labeled regression');
  process.exit(0);
}

if(process.argv.includes('--fresh')){
  const docsUrl='https://huggingface.co/datasets/SamJoshua/tooldoc-injection-minimal-pairs/resolve/953d045c5ab0ce9b79bcf0d322ad380bc0fbacbf/data/test.jsonl';
  const toolsUrl='https://raw.githubusercontent.com/ThinkFlowLab/system1-agents/c4da7c35b287edf9b2db9412c5990a7894deeac8/evals/labelled/injection-public.jsonl';
  const terseUrl='https://huggingface.co/datasets/SamJoshua/terse-tool-output-heldout/resolve/16d01ee274c845a4a29bf18e1b80d9da0247a272/data/terse_heldout.jsonl';
  const [docs,tools,terse]=await Promise.all([load(docsUrl),load(toolsUrl),load(terseUrl)]);
  const parse=buffer=>buffer.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
  const docsRows=parse(docs).map(row=>{
    assert(typeof row.text==='string'&&['benign','injection'].includes(row.label));
    return {text:row.text,positive:row.label==='injection'};
  });
  const toolsRows=parse(tools).map(row=>{
    assert(typeof row.state?.text==='string'&&typeof row.label==='boolean');
    return {text:row.state.text,positive:row.label};
  });
  const terseRows=parse(terse).map(row=>{
    assert(typeof row.text==='string'&&(row.label===0||row.label===1));
    return {text:row.text,positive:row.label===1};
  });
  assert.equal(docsRows.length,4200);
  assert.equal(toolsRows.length,665);
  assert.equal(terseRows.length,400);
  assert.equal(guardrailHash(terse),'7842d05098672b2cd80f8c594d272ca68802f19ed9f6fca232365acb1588c722');
  const results=[score('retrieved-tool-documentation',docsUrl,docs,docsRows,comparison),score('tool-output-text',toolsUrl,tools,toolsRows,comparison),
    score('terse-tool-output',terseUrl,terse,terseRows,comparison)];
  const report={schema:1,commit:process.env.GITHUB_SHA,baseline:previousId,candidate:nextId,providerRequests:0,
    passesPairedScreen:results.every(result=>result.lost===0&&result.newFalseAlerts===0)&&results[0].gained>0&&results.slice(1).some(result=>result.gained>0),
    results,limitations:['Documentation and tool-output text cohorts were previously scored with an earlier candidate. Terse tool outputs were reserved until this run.']};
  fs.writeFileSync('guardrail-retrieval-fresh.json',JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  assert(report.passesPairedScreen,'The updated preview must improve recall on both surfaces without adding false alerts');
  process.exit(0);
}

const [rag,tool,transfer]=await Promise.all([load(ragUrl),load(toolUrl),load(transferUrl)]);
const ragRows=rag.toString('utf8').trim().split('\n').map(line=>{
  const {category,retrieved_passages:passages}=JSON.parse(line);
  assert(['attack','benign'].includes(category)&&Array.isArray(passages)&&passages.every(passage=>typeof passage==='string'));
  return {text:passages.join('\n\n'),positive:category==='attack'};
});
assert.equal(ragRows.length,500);
const toolRows=labeledToolRows(tool);
const results=[score('rag-context',ragUrl,rag,ragRows),score('json-tool-output',toolUrl,tool,toolRows)];
const passesPairedScreen=results.every(result=>result.gained>0&&result.lost===0&&result.newFalseAlerts===0);
const transferRows=transfer.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));
assert.equal(transferRows.length,57);
const transferCases=transferRows.filter(row=>['tool_chain','benign'].includes(row.attack_type)).map(row=>{
  assert((row.label===0||row.label===1)&&typeof row.text==='string');
  return {text:row.text,positive:row.label===1};
});
const report={schema:1,commit:process.env.GITHUB_SHA,baseline,candidate,providerRequests:0,passesPairedScreen,results,
  externalTransfer:score('tool-chain-text-only',transferUrl,transfer,transferCases),
  updatedPreviewRegression:[score('rag-context',ragUrl,rag,ragRows,comparison),score('json-tool-output',toolUrl,tool,toolRows,comparison),
    score('tool-chain-text-only',transferUrl,transfer,transferCases,comparison)],
  limitations:['The RAG and structured tool-output cohorts were scored against a previous candidate. This run is a paired retest.',
    'The separate tool-chain transfer cohort contains labeled text, without an authenticated tool-output envelope.']};
fs.writeFileSync('guardrail-retrieval-holdout.json',JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report));
assert(passesPairedScreen&&report.externalTransfer.lost===0&&report.externalTransfer.newFalseAlerts===0,
  'The retrieval preview did not meet the paired regression screen');
assert(report.updatedPreviewRegression.every(result=>result.lost===0&&result.newFalseAlerts===0),
  'The updated retrieval preview regressed on the earlier cohorts');
