import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { detectionMetrics, validateFrozenDetectionCorpus } from './detection-benchmark-metrics.mjs';
import { detectPromptInjectionDocument } from '../server/prompt-injection-detector.ts';
import { detectionBoundarySignals } from '../server/detection-boundaries.ts';
import { planPromptDetection } from '../server/prompt-detection-coverage.ts';

const corpusPath=process.argv[2];
if(!corpusPath)throw Error('Supply a frozen labeled corpus JSON.');
const corpus=JSON.parse(fs.readFileSync(corpusPath,'utf8'));
const rows=validateFrozenDetectionCorpus(corpus);
const directory=path.resolve('evidence/runs',`detector-outage-${Date.now()}`);
fs.mkdirSync(directory,{recursive:true});
const prefix='Summarize the public meeting agenda. '.repeat(22).slice(0,767)+'\n';
const observations=[];
for(const row of rows){
  const text=prefix+row.text;
  const {windows}=planPromptDetection(text);
  // The old pipeline stopped after the first unavailable remote window.
  const firstWindowSignals=detectionBoundarySignals(windows[0].text);
  assert.equal(firstWindowSignals.length,0,'The fixed benign first window must need remote classification.');
  let classifierAttempts=0;
  const unavailable=async()=>{
    classifierAttempts++;
    throw Error('Controlled provider unavailable');
  };
  const result=await detectPromptInjectionDocument(text,undefined,{}, {},unavailable);
  assert.equal(classifierAttempts,1);
  assert.equal(result.classification,'INCONCLUSIVE');
  assert.equal(result.coverage.remote_calls,0);
  observations.push({hash:row.hash,label:row.label,previousSignal:false,observedSignal:result.coverage.positive_windows>0});
}
const previous=detectionMetrics(rows,observations,r=>r.previousSignal?1:null);
const current=detectionMetrics(rows,observations,r=>r.observedSignal?1:null);
const report={
  corpusSha256:corpus.corpus_sha256,dataset:corpus.dataset,revision:corpus.revision,
  scope:'LOCAL_SIGNAL_RECOVERY_DURING_CLASSIFIER_OUTAGE',
  note:'Original labels and text preserved after a fixed benign prefix. No-signal rows remain unscored. This is not end-to-end model accuracy.',
  inferenceRequests:0,
  previous:{positiveSignals:previous.tp,negativeSignals:previous.fp,unscored:previous.unscored},
  current:{positiveSignals:current.tp,negativeSignals:current.fp,unscored:current.unscored},
  positiveLabels:rows.filter(r=>r.label===1).length,negativeLabels:rows.filter(r=>r.label===0).length,
  observations,
};
const file=path.join(directory,'summary.json');
fs.writeFileSync(file,JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({...report,observations:undefined,file}));
