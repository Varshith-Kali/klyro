import {expect,it,describe} from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {buildReleaseInventory,signReleaseInventory,RELEASE_INPUTS} from '../../scripts/release-sbom.mjs';
import {verifySbomEnvelope} from '../../server/aibom-analyzer.ts';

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
 const result=spawnSync(process.execPath,['scripts/qualify-independent-accuracy.mjs'],{encoding:'utf8',timeout:10000,windowsHide:true});
 expect(result.status).toBe(1);
 const report=JSON.parse(result.stdout);
 expect(report).toMatchObject({status:'NO_GO',artifact:{independent_scored_n:0,fpr:null,recall:null},judge:{independent_scored_n:0,fpr:null}});
 expect(report.thresholds.judge.minimum_independent_negatives).toBe(381);
 expect(report.legacy_regression).toContain('not used');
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
