import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {detectionMetrics,interval} from './detection-benchmark-metrics.mjs';

const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const digest = value => typeof value==='string' && /^[a-f0-9]{64}$/.test(value);
const identifier = value => typeof value==='string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(value);
const time = value => typeof value==='string' && /^\d{4}-\d\d-\d\dT.*Z$/.test(value) ? Date.parse(value) : NaN;
function requireEvidence(ok, message) {
  if(!ok)throw Error(message);
}

// Planning only. Count misses and abstentions against the bound, as in summarize.
// Never substitute a projected sample size for reviewed observations.
export function cohortRequirements(limits, summary={}) {
  const missed=(summary.fn??0)+(summary.unscored_positive??0);
  const unsafe=(summary.fp??0)+(summary.unscored_negative??0);
  function minimum(errors, qualifies) {
    let low=errors, high=errors+1;
    while(!qualifies(high)){
      high*=2;
      if(!Number.isSafeInteger(high))throw Error('Unreachable confidence requirement');
    }
    while(high-low>1){
      const mid=Math.floor((low+high)/2);
      if(qualifies(mid))high=mid;else low=mid;
    }
    return high;
  }
  return {
    scope:'PLANNING_ONLY_NO_ADDITIONAL_ERRORS',
    positive_families:minimum(missed,n=>interval(n-missed,n)[0]>=limits.minimum_recall_wilson95_lower),
    negative_families:Math.max(limits.minimum_independent_negatives,
      minimum(unsafe,n=>interval(unsafe,n)[1]<=limits.maximum_fpr_wilson95_upper)),
  };
}

function summarize(cases, answers) {
  const metrics=detectionMetrics(cases,answers,row=>row.prediction);
  const {tp,fp,tn,fn,unscored_positive,unscored_negative}=metrics;
  const negatives=tn+fp+unscored_negative;
  return {...metrics,negatives,
    conservative_recall_ci95:interval(tp,tp+fn+unscored_positive),
    conservative_fpr_ci95:interval(fp+unscored_negative,negatives)};
}

// One independently sourced family per trial. Missing outcomes remain in
// both confidence bounds. Never count engines or variants as extra trials.
function indexFamilies(manifest) {
  const {cases}=manifest;
  requireEvidence(Array.isArray(cases)&&cases.length>0,'Missing cases');
  const families=new Set(),expected=new Map(),groups=new Map();
  for(const item of cases){
    requireEvidence(digest(item.hash)&&digest(item.family_sha256)&&[0,1].includes(item.label)&&
      identifier(item.format)&&identifier(item.engine)&&digest(item.oracle_sha256),'Invalid case provenance');
    requireEvidence(!families.has(item.family_sha256)&&!expected.has(item.hash),'Duplicate sample or family');
    families.add(item.family_sha256);
    expected.set(item.hash,item);
    const key=JSON.stringify([item.engine,item.format]);
    if(!groups.has(key))groups.set(key,{engine:item.engine,format:item.format,cases:[],answers:[]});
    groups.get(key).cases.push(item);
  }
  return {cases,expected,groups};
}

export function scoreCohort(lane, manifest, run, policy) {
  const {cases,expected,groups}=indexFamilies(manifest);
  requireEvidence(Array.isArray(run.observations),'Missing outcomes');
  for(const row of run.observations){
    const item=expected.get(row.hash);
    requireEvidence(item && row.label===item.label && row.engine===item.engine && row.format===item.format &&
      [0,1,null].includes(row.prediction)&&digest(row.evidence_sha256),'Unexpected, relabelled or invalid outcome');
    groups.get(JSON.stringify([item.engine,item.format])).answers.push(row);
  }
  const summary=summarize(cases,run.observations);
  const limits=policy[lane];
  const pass=summary.tn+summary.fp>=limits.minimum_independent_negatives &&
    summary.conservative_recall_ci95?.[0]>=limits.minimum_recall_wilson95_lower &&
    summary.conservative_fpr_ci95?.[1]<=limits.maximum_fpr_wilson95_upper;
  return {...summary,independent_scored_n:summary.n,status:pass?'PASS':'BELOW_THRESHOLD',planning:cohortRequirements(limits,summary),
    groups:[...groups.values()].map(g=>({engine:g.engine,format:g.format,...summarize(g.cases,g.answers)}))};
}

function signedPayload(envelope, key) {
  requireEvidence(typeof key==='string' && /^[0-9a-f]{64}$/.test(key),'Missing reviewed Ed25519 trust anchor');
  const publicKey=crypto.createPublicKey({key:Buffer.from('302a300506032b6570032100'+key,'hex'),type:'spki',format:'der'});
  const bytes=Buffer.from(JSON.stringify(envelope.payload));
  requireEvidence(typeof envelope.signature==='string' && /^[a-f0-9]{128}$/.test(envelope.signature) &&
    crypto.verify(null,bytes,publicKey,Buffer.from(envelope.signature,'hex')),'Invalid evidence signature');
  return envelope.payload;
}

function reviewedManifest(lane, envelope, trust) {
  requireEvidence(['artifact','judge'].includes(lane),'Invalid lane');
  requireEvidence(trust && digest(trust.runner_key) && trust.oracle_key!==trust.runner_key,'Independent oracle and runner keys required');
  const manifest=signedPayload(envelope,trust.oracle_key);
  requireEvidence(manifest.schema==='klyro.frozen.v1' && manifest.lane===lane &&
    manifest.independent===true && manifest.licensed===true && manifest.excluded_from_training===true &&
    manifest.oracle_validated===true && digest(manifest.provenance_sha256),'Missing reviewed holdout provenance');
  requireEvidence(lane==='judge'?manifest.owned_target===true:manifest.loader_equivalence_verified===true,
    'Missing owned-target or artifact loader verification');
  const manifestHash=hash(JSON.stringify(manifest));
  requireEvidence(trust.manifest_sha256===manifestHash,'Wrong frozen membership');
  requireEvidence(time(manifest.frozen_at)<=Date.now(),'Invalid freeze time');
  return {manifest,manifestHash};
}

// Validate the independent oracle's envelope before allocating an evaluation run.
// This has no runner output and can never produce a release qualification.
export function preflightCohort(lane,envelope,policy) {
  const {manifest,manifestHash}=reviewedManifest(lane,envelope,policy.trust?.[lane]);
  const {cases}=indexFamilies(manifest);
  const minimum=cohortRequirements(policy[lane]);
  const positives=cases.filter(item=>item.label===1).length;
  const negatives=cases.length-positives;
  const shortfall={
    positive:Math.max(0,minimum.positive_families-positives),
    negative:Math.max(0,minimum.negative_families-negatives),
  };
  return {lane,scope:'MANIFEST_ONLY',qualified:false,manifest_sha256:manifestHash,
    positives,negatives,shortfall,minimum_met:!shortfall.positive&&!shortfall.negative};
}

export function verifyCohort(lane, bundle, trust, source, policy) {
  const {manifest,manifestHash}=reviewedManifest(lane,bundle.manifest,trust);
  const run=signedPayload(bundle.run,trust.runner_key);
  requireEvidence(run.schema==='klyro.observed.v1' && run.lane===lane && identifier(run.id) &&
    run.manifest_sha256===manifestHash &&
    digest(source) && run.source_sha256===source,'Wrong source, run or frozen membership');
  requireEvidence(time(manifest.frozen_at)<time(run.started_at)&&time(run.started_at)<=time(run.finished_at)&&
    time(run.finished_at)<=Date.now(),'Invalid freeze or run times');
  return {...scoreCohort(lane,manifest,run,policy),manifest_sha256:manifestHash,source_sha256:source,
    run_id:run.id,run_sha256:hash(JSON.stringify(run))};
}

// Hash tracked Git blobs, independent of checkout line endings. Only detached
// capture files are excluded so a signed run can be checked in after capture.
export function sourceIdentity(root) {
  const git=(...args)=>execFileSync('git',args,{cwd:root,windowsHide:true,maxBuffer:16*1024*1024});
  requireEvidence(!git('status','--porcelain','--untracked-files=normal').length,'Qualification requires clean source');
  const entries=git('ls-tree','-r','-z','HEAD').toString().split('\0').filter(line=>
    !/\tconfig\/qualification\/(artifact|judge)\.json$/.test(line));
  return hash(entries.join('\0'));
}

export function qualify(root) {
  const raw=fs.readFileSync(path.join(root,'config/accuracy-qualification.json'));
  const policy=JSON.parse(raw);
  const report={at:new Date().toISOString(),scope:policy.scope,policy_sha256:hash(raw),
    thresholds:{artifact:policy.artifact,judge:policy.judge},blockers:[],
    legacy_regression:'Preserved unchanged; not used as independent release accuracy'};
  for(const lane of ['artifact','judge']){
    try {
      const trust=policy.trust?.[lane];
      requireEvidence(trust,'No reviewed oracle key, runner key and frozen cohort digest');
      const file=path.join(root,'config/qualification',lane+'.json');
      requireEvidence(fs.realpathSync(file)===path.join(fs.realpathSync(root),'config/qualification',lane+'.json'),'Evidence path must be local and direct');
      const stat=fs.lstatSync(file);
      requireEvidence(stat.isFile()&&stat.size<=32*1024*1024,'Invalid evidence file or size');
      report[lane]=verifyCohort(lane,JSON.parse(fs.readFileSync(file)),trust,sourceIdentity(root),policy);
      if(report[lane].status!=='PASS')report.blockers.push(lane+': confidence or sample requirement not met');
    } catch(error) {
      report[lane]={status:'NOT_ESTABLISHED',independent_scored_n:0,precision:null,recall:null,fpr:null,planning:cohortRequirements(policy[lane])};
      report.blockers.push(lane+': '+error.message);
    }
  }
  report.status=report.blockers.length?'NO_GO':'PASS';
  return report;
}
