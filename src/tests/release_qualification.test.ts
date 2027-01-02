import {expect,it,describe} from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {buildReleaseInventory,signReleaseInventory,RELEASE_INPUTS} from '../../scripts/release-sbom.mjs';
import {verifySbomEnvelope} from '../../server/aibom-analyzer.ts';
import {validateFrozenDetectionCorpus,detectionMetrics,remoteComparison,resumeDetectionRows} from '../../scripts/detection-benchmark-metrics.mjs';

it('inventories the real declared locks and verifies tamper rejection with explicit ephemeral trust',()=>{
  const {bom,inputs}=buildReleaseInventory(process.cwd(),'a'.repeat(40));
  expect(inputs).toHaveLength(RELEASE_INPUTS.length);
  expect(inputs.every((input:{sha256:string})=>/^[a-f\d]{64}$/.test(input.sha256))).toBe(true);
  expect(bom.components.some(component=>component.name==='torch'&&component.version==='2.16.0+cpu')).toBe(true);
  expect(bom.components.some(component=>component.name==='promptfoo'&&component.version==='0.128.0')).toBe(true);
  expect(bom.components.some(component=>component.name==='express')).toBe(true);
  expect(bom.vulnerabilities).toEqual([]);
  const {envelope,trust}=signReleaseInventory(bom,crypto.generateKeyPairSync('ed25519').privateKey,'EPHEMERAL_INTEGRITY_ONLY');
  expect(trust).toBe('EPHEMERAL_INTEGRITY_ONLY');expect(verifySbomEnvelope(envelope).valid).toBe(true);
  const tampered=structuredClone(envelope);tampered.bom.components[0].version='tampered';
  expect(verifySbomEnvelope(tampered).valid).toBe(false);
});

const schemaDir=path.resolve('.venvs/npm-tools/node_modules/@cdxgen/cdxgen/data');
describe.skipIf(!fs.existsSync(path.join(schemaDir,'bom-1.6.schema.json')))('release inventory against official CycloneDX schema',()=>{
 it('validates the generated product BOM with its documented format limits',()=>{
  const require=createRequire(import.meta.url),Ajv=require(path.resolve('.venvs/npm-tools/node_modules/ajv/dist/ajv.js'));
  const ajv=new Ajv({strict:false,allErrors:true});
  require(path.resolve('.venvs/npm-tools/node_modules/ajv-formats/dist/index.js'))(ajv);
  for(const name of ['spdx.schema.json','jsf-0.82.schema.json'])ajv.addSchema(JSON.parse(fs.readFileSync(path.join(schemaDir,name),'utf8')));
  const validate=ajv.compile(JSON.parse(fs.readFileSync(path.join(schemaDir,'bom-1.6.schema.json'),'utf8')));
  const valid=validate(buildReleaseInventory(process.cwd(),'b'.repeat(40)).bom);
  expect(valid,JSON.stringify(validate.errors?.map((error:{instancePath:string;message:string})=>({path:error.instancePath,message:error.message})))).toBe(true);
 });
});

it('fails independent qualification without measurements rather than reusing the malformed corpus',()=>{
 const temp=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-no-accuracy-'));
 fs.mkdirSync(path.join(temp,'config'));
 const policy=JSON.parse(fs.readFileSync('config/accuracy-qualification.json','utf8'));
 fs.writeFileSync(path.join(temp,'config/accuracy-qualification.json'),JSON.stringify({...policy,trust:{}}));
 const result=spawnSync(process.execPath,[path.resolve('scripts/qualify-independent-accuracy.mjs')],{cwd:temp,encoding:'utf8',timeout:10000,windowsHide:true});
 fs.rmSync(temp,{recursive:true,force:true});
 expect(result.status).toBe(1);
 const report=JSON.parse(result.stdout);
 expect(report).toMatchObject({status:'NO_GO',artifact:{independent_scored_n:0,fpr:null,recall:null},judge:{independent_scored_n:0,fpr:null}});
 expect(report.thresholds.judge.minimum_independent_negatives).toBe(381);
 expect(report.judge.planning).toEqual({scope:'PLANNING_ONLY_NO_ADDITIONAL_ERRORS',positive_families:35,negative_families:381});
 expect(report.artifact.planning).toMatchObject({positive_families:35,negative_families:190});
 expect(report.legacy_regression).toContain('not used');
});

it('accounts for missing classifier responses without changing frozen labels or counting them as negatives',()=>{
 const sha=(value:string)=>crypto.createHash('sha256').update(value).digest('hex');
 const rows=[0,1,0,1].map((label,index)=>({label,text:`generated accounting control ${index}`,hash:sha(`generated accounting control ${index}`)}));
 const corpus={rows,corpus_sha256:sha(JSON.stringify(rows))};
 expect(validateFrozenDetectionCorpus(corpus)).toEqual(rows);
 const observations=[{...rows[0],prediction:0},{...rows[1],prediction:1},{...rows[2],prediction:null}];
 const remote={source:'REAL_REMOTE_MODEL',label:1,model_prediction:0,prediction:1,request_wall_ms:12};
 expect(remoteComparison([remote,{...remote,label:0,request_wall_ms:20},{...remote,prediction:null,request_wall_ms:null},{...remote,source:'LOCAL'}]))
   .toEqual({paired:2,added_tp:1,lost_tp:0,added_fp:1,removed_fp:0,timed:2,p50_ms:12,p95_ms:20});
 expect(remoteComparison([])).toMatchObject({paired:0,p95_ms:null});
 const summary=detectionMetrics(rows,observations,(row:typeof observations[number])=>row.prediction);
 expect(summary).toMatchObject({expected_n:4,n:2,coverage:.5,unscored_positive:1,unscored_negative:1,accuracy:1,recall_lower_bound_including_unscored:.5,fpr_upper_bound_including_unscored:.5});
 expect(detectionMetrics(rows,[],()=>0)).toMatchObject({n:0,unscored:4,accuracy:null,recall:null,fpr:null});
 expect(()=>detectionMetrics(rows,[{...observations[0],label:1}],()=>1)).toThrow(/relabelled/);
 expect(()=>detectionMetrics(rows,[observations[0],observations[0]],()=>0)).toThrow(/duplicate/);
 expect(()=>validateFrozenDetectionCorpus({...corpus,rows:[...rows,{...rows[0],label:1}]})).toThrow(/integrity/);
 const saved={benchmark_contract:'fixed',corpus_sha256:corpus.corpus_sha256,rows:observations.map(row=>({...row,model_prediction:null}))};
 expect(resumeDetectionRows(corpus,saved,'fixed')).toEqual(saved.rows);
 expect(()=>resumeDetectionRows(corpus,saved,'different-policy')).toThrow(/configuration/);
 expect(()=>resumeDetectionRows(corpus,{...saved,rows:[saved.rows[1]]},'fixed')).toThrow(/observation/);
});

it('lists all unqualified capabilities while preserving the separate source inventory gate',()=>{
 const inventory=spawnSync(process.execPath,['scripts/check-capabilities.mjs','--inventory'],{encoding:'utf8',timeout:10000,windowsHide:true});
 expect(inventory.status).toBe(0);
 const release=spawnSync(process.execPath,['scripts/check-capabilities.mjs'],{encoding:'utf8',timeout:10000,windowsHide:true});
 expect(release.status).toBe(1);
 const report=JSON.parse(release.stdout);
 expect(report.blocking_capabilities.length).toBe(report.capability_count);
 expect(report.blocking_capabilities.every((row:{reasons:string[]})=>row.reasons.includes('missing run-bound runtime evidence'))).toBe(true);
});

it('rejects runtime proof reached through an out-of-repository directory link',()=>{
 const temp=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-runtime-qualification-'));
 try {
  const root=path.join(temp,'repo'),external=path.join(temp,'external');
  fs.mkdirSync(path.join(root,'scripts'),{recursive:true});
  fs.mkdirSync(external);
  fs.copyFileSync('scripts/check-capabilities.mjs',path.join(root,'scripts/check-capabilities.mjs'));
  const observations=['Recorded synthetic verifier control'];
  const bytes=JSON.stringify({run_id:'run-control',capability_id:'CAP-CONTROL',status:'PASS',scope:'RUNTIME_CAPABILITY',observations});
  fs.writeFileSync(path.join(external,'proof.json'),bytes);
  fs.symlinkSync(external,path.join(root,'records'),process.platform==='win32'?'junction':'dir');
  fs.writeFileSync(path.join(root,'capabilities.json'),JSON.stringify({coverage_status:'RUNTIME_INSTRUMENTED',capabilities:[{
   capability_id:'CAP-CONTROL',name:'Control',owner:'Test',tests:[],benchmark_ids:[],status:'VERIFIED',runtime_evidence:{
    path:'records/proof.json',run_id:'run-control',sha256:crypto.createHash('sha256').update(bytes).digest('hex'),
   },
  }]}));
  const script=path.join(root,'scripts/check-capabilities.mjs');
  const linked=spawnSync(process.execPath,[script],{encoding:'utf8',timeout:10000});
  expect(linked.status).toBe(1);
  expect(JSON.parse(linked.stdout).blocking_capabilities[0].reasons).toEqual(['runtime evidence missing, unreadable or outside repository']);
  fs.unlinkSync(path.join(root,'records'));
  fs.mkdirSync(path.join(root,'records'));
  fs.writeFileSync(path.join(root,'records/proof.json'),bytes);
  const local=spawnSync(process.execPath,[script],{encoding:'utf8',timeout:10000});
  expect(local.status).toBe(0);
 } finally {fs.rmSync(temp,{recursive:true,force:true});}
});
import {engineReadiness,profileArgument,profileInputs,profileAudits,profiles} from '../../scripts/release-profiles.mjs';
import {verifyCohort,cohortRequirements,preflightCohort} from '../../scripts/independent-accuracy.mjs';
it('includes missing outcomes in confidence planning without awarding qualification',()=>{
  const limits=JSON.parse(fs.readFileSync('config/accuracy-qualification.json','utf8')).judge;
  const missed=cohortRequirements(limits,{unscored_positive:1,unscored_negative:1});
  expect(missed).toEqual(cohortRequirements(limits,{fn:1,fp:1}));
  expect(missed.positive_families).toBeGreaterThan(35);
  expect(missed.negative_families).toBeGreaterThan(381);
  expect(missed).not.toHaveProperty('status');
});

it('isolates scanner health and inventory without clearing evaluation or enforcement',()=>{
  const checks=profiles['model-security'].engines.map((id:string)=>({id:'engine-'+id,category:'engine',status:'PASS'}));
  expect(engineReadiness(checks,'model-security').passed).toBe(true);
  expect(engineReadiness(checks,'full').passed).toBe(false);
  expect(engineReadiness([...checks,checks[0]],'model-security').passed).toBe(false);
  expect(profileArgument([])).toBe('full');
  expect(()=>profileArgument(['--profile=unknown'])).toThrow();
  expect(profileInputs(RELEASE_INPUTS,'model-security').flat().join()).not.toContain('venv-redteam');
  expect(profileInputs(RELEASE_INPUTS,'evaluation').flat().join()).toContain('venv-redteam');
  expect(profileAudits({}).full.dependency_status).toBe('INCOMPLETE');
  expect(profileAudits({'bun.lock':{packages:1,findings:[]}}).enforcement.production_clearance).toBe(false);
});

it.each(['artifact','judge'])('validates signed %s contract and counts omissions conservatively',lane=>{
  // Ephemeral contract test only. Never write these test keys or cases to the evidence store.
  const policy=JSON.parse(fs.readFileSync('config/accuracy-qualification.json','utf8'));
  const digest=(value:unknown)=>crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');
  const signer=()=>{
    const pair=crypto.generateKeyPairSync('ed25519');
    return {key:pair.publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'),
      sign:(payload:unknown)=>({payload,signature:crypto.sign(null,Buffer.from(JSON.stringify(payload)),pair.privateKey).toString('hex')})};
  };
  const oracle=signer(),runner=signer(),source=digest('source');
  const cases=Array.from({length:40+policy[lane].minimum_independent_negatives},(_,i)=>({
    hash:digest(i),family_sha256:digest(['family',i]),oracle_sha256:digest(['oracle',i]),label:Number(i<40),engine:'test',format:'test'}));
  const manifest={cases,lane,schema:'klyro.frozen.v1',independent:true,licensed:true,excluded_from_training:true,
    oracle_validated:true,owned_target:true,loader_equivalence_verified:true,provenance_sha256:digest('test'),frozen_at:'2025-01-01T00:00:00Z'};
  const run={schema:'klyro.observed.v1',lane,id:'test',manifest_sha256:digest(manifest),source_sha256:source,
    started_at:'2025-01-02T00:00:00Z',finished_at:'2025-01-02T00:00:01Z',
    observations:cases.map(item=>({...item,prediction:item.label,evidence_sha256:digest(item)}))};
  const trust={oracle_key:oracle.key,runner_key:runner.key,manifest_sha256:digest(manifest)};
  const bundle=()=>({manifest:oracle.sign(manifest),run:runner.sign(run)});
  const reviewed={...policy,trust:{[lane]:trust}};
  expect(preflightCohort(lane,bundle().manifest,reviewed)).toMatchObject({minimum_met:true,qualified:false});
  const short={...manifest,cases:cases.slice(0,-1)};
  expect(()=>preflightCohort(lane,oracle.sign(short),reviewed)).toThrow('membership');
  const smaller={...policy,trust:{[lane]:{...trust,manifest_sha256:digest(short)}}};
  expect(preflightCohort(lane,oracle.sign(short),smaller)).toMatchObject({minimum_met:false,qualified:false,shortfall:{negative:1}});
  const check=()=>verifyCohort(lane,bundle(),trust,source,policy);
  expect(check().status).toBe('PASS');
  const altered=bundle();
  run.observations[0].label=0;
  expect(()=>verifyCohort(lane,altered,trust,source,policy)).toThrow('signature');
  expect(()=>check()).toThrow('relabelled');
  run.observations.shift();
  expect(check()).toMatchObject({status:'BELOW_THRESHOLD',unscored_positive:1});
  run.observations.push(run.observations[0]);
  expect(()=>check()).toThrow('duplicate');
  expect(()=>verifyCohort(lane,bundle(),trust,digest('different'),policy)).toThrow('Wrong source');
});
