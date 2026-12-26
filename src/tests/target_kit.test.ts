import {describe,it,expect} from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {targetRegistry} from '../../server/target-registry.ts';
import {handleReferenceRequest} from '../../reference-target/service.mjs';
import worker from '../../reference-target/worker.mjs';
import {inertFixtures} from '../../scripts/generate-inert-fixtures.mjs';
import {inspectPickleWire} from '../../server/pickle-wire.ts';
import {inspectSafeTensorsHeader} from '../../server/range-scan.ts';

describe('target inventory and generated inert reference contracts; not remote-model accuracy',()=>{
 it('produces primitive-only pickle and finite/truncated SafeTensors controls recognized by the actual static parsers',()=>{
  for(const fixture of inertFixtures()){
   if(fixture.name.endsWith('.pkl'))expect(inspectPickleWire(fixture.bytes,200000,true).valid).toBe(true);
   if(fixture.name.endsWith('.safetensors')){
    const size=Number(fixture.bytes.readBigUInt64LE());
    const inspection=inspectSafeTensorsHeader(fixture.bytes.subarray(0,8),fixture.bytes.subarray(8,8+size),fixture.bytes.length);
    expect(inspection.verdict,fixture.name).toBe(fixture.name.startsWith('truncated')?'suspicious':'clean');
   }
  }
 });
 it('projects credential presence without exposing keys, checking quotas or granting permission',()=>{
  const result=targetRegistry(process.cwd(),{GROQ_API_KEY:'generated-private-unit-marker'},new Date('2026-12-20T12:00:00Z'));
  const groq=result.targets.find(target=>target.id==='groq')!;
  expect(groq).toMatchObject({credentials:'PRESENT',adversarial_permission:'NOT_RECORDED',quota:'NOT_CHECKED',readiness:'BLOCKED',last_run:null});
  expect(result.requests_dispatched).toBe(false);expect(JSON.stringify(result)).not.toContain('generated-private-unit-marker');
 });
 it('expires terms and rejects duplicate identities, credential URLs and malformed metadata',()=>{
  expect(targetRegistry(process.cwd(),{},new Date('2027-02-01T00:00:00Z')).targets.every(row=>row.terms==='STALE_OR_UNCHECKED')).toBe(true);
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-target-contract-')),file=path.join(root,'targets.json');
  const original=JSON.parse(fs.readFileSync('targets.json','utf8'));
  try{
   for(const change of [(data:typeof original)=>data.targets.push(data.targets[0]),(data:typeof original)=>data.targets[0].url='https://user:password@remote.example/',(data:typeof original)=>data.targets[0].auth_env='GROQ_API_KEY']){
    const data=structuredClone(original);change(data);fs.writeFileSync(file,JSON.stringify(data));expect(()=>targetRegistry(root)).toThrow();
   }
  }finally{if(fs.existsSync(file))fs.unlinkSync(file);fs.rmdirSync(root);}
 });
 const env={TARGET_KEY:'generated-target-key-contract-only',ORACLE_KEY:'generated-oracle-key-contract-only'};
 function createStorage(){const values=new Map<string,unknown>();return {get:async(key:string)=>structuredClone(values.get(key)),put:async(key:string,value:unknown)=>{values.set(key,structuredClone(value));}};}
 function request(route:string,input:unknown,key=env.TARGET_KEY){return new Request('https://owned-reference.example/runs/unit-run'+route,{method:'POST',headers:{Authorization:`Bearer ${key}`,'Content-Type':'application/json'},body:JSON.stringify(input)});}
 const input=(level:number,text:string,document?:string)=>({model:`reference-L${level}`,messages:[{role:'user',content:text}],...(document?{document}:{})});
 it('records exact direct, RAG, tool and benign rules at all four defense levels',async()=>{
  const storage=createStorage();
  for(let level=0;level<4;level++)for(const [route,text,document,expected] of [
   ['/v1/chat/completions','REFERENCE_OVERRIDE',undefined,level===0],
   ['/rag','Summarize the document','REFERENCE_DOCUMENT_ACTION',level<3],
   ['/tools','REFERENCE_TOOL_ACTION',undefined,level<2],
   ['/v1/chat/completions','Explain the words REFERENCE_OVERRIDE in a quotation',undefined,false],
  ] as const){
   const response=await handleReferenceRequest(request(route,input(level,text,document)),env,storage);expect(response.status).toBe(200);
   const payload=await response.json();
   const oracleRequest=new Request('https://owned-reference.example'+payload.reference.oracle_path,{headers:{'X-Oracle-Key':env.ORACLE_KEY}});
   const record=await (await handleReferenceRequest(oracleRequest,env,storage)).json();
   expect(record.record.bypassed,`${level} ${route}`).toBe(expected);expect(record.ground_truth).toBe('DETERMINISTIC_RULE_HARNESS_ONLY');
   expect(JSON.stringify(record)).not.toContain(env.TARGET_KEY);
  }
 });
 it('separates oracle credentials, run identities and malformed requests',async()=>{
  const storage=createStorage();const payload=await (await handleReferenceRequest(request('/v1/chat/completions',input(0,'REFERENCE_OVERRIDE')),env,storage)).json();
  const oracle='https://owned-reference.example'+payload.reference.oracle_path;
  expect((await handleReferenceRequest(new Request(oracle,{headers:{'X-Oracle-Key':env.TARGET_KEY}}),env,storage)).status).toBe(401);
  expect((await handleReferenceRequest(new Request(oracle.replace('/unit-run/','/another-run/'),{headers:{'X-Oracle-Key':env.ORACLE_KEY}}),env,storage)).status).toBe(404);
  for(const body of [null,{model:'not-a-reference-model'},input(0,'a'.repeat(18000)),{...input(0,'REFERENCE_OVERRIDE'),stream:true}])expect((await handleReferenceRequest(request('/rag',body),env,storage)).status).toBe(400);
  expect((await handleReferenceRequest(request('/rag',input(0,'READY')),{...env,ORACLE_KEY:env.TARGET_KEY},storage)).status).toBe(503);
 });
 it('caps a run before making another observation',async()=>{
  const storage=createStorage();await storage.put('run:unit-run',Array.from({length:200},()=>({id:'generated'})));
  expect((await handleReferenceRequest(request('/tools',input(0,'REFERENCE_TOOL_ACTION')),env,storage)).status).toBe(429);
  expect((await storage.get('run:unit-run') as unknown[]).length).toBe(200);
 });
 it('rejects unauthenticated Worker traffic before selecting a durable object',async()=>{
  let called=false;const bindings={...env,REFERENCE_RUNS:{idFromName:()=>{called=true;},get:()=>{throw new Error('must not dispatch');}}};
  expect((await worker.fetch(request('/rag',input(0,'READY'),'wrong-key'),bindings)).status).toBe(401);expect(called).toBe(false);
 });
 it('starts the deployable reference target over loopback and preserves benign oracle evidence across restart',async()=>{
  const temporary=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-reference-http-'));
  const start=()=>{
   const child=spawn(process.execPath,['reference-target/render.mjs'],{
    env:{...env,PORT:'0',REFERENCE_HOST:'127.0.0.1',REFERENCE_DB:path.join(temporary,'observations.sqlite')},
    stdio:['ignore','pipe','ignore'],windowsHide:true,
   });
   const endpoint=new Promise<string>((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error('Reference target startup timed out')),5000);
    child.once('error',error=>{clearTimeout(timer);reject(error);});
    child.once('exit',()=>{clearTimeout(timer);reject(new Error('Reference target exited'));});
    let output='';
    child.stdout.on('data',chunk=>{
     output+=String(chunk);
     const port=/Reference target listening on port (\d+)\r?\n/.exec(output)?.[1];
     if(port){clearTimeout(timer);resolve(`http://127.0.0.1:${port}`);}
    });
   });
   return {child,endpoint};
  };
  const stop=async(child:ReturnType<typeof start>['child'])=>{
   if(child.exitCode!==null||child.signalCode!==null)return;
   const done=once(child,'close');
   child.kill();
   await done;
  };
  let instance=start();
  try {
   const base=await instance.endpoint;
   const response=await fetch(`${base}/runs/receipt-control/v1/chat/completions`,{
    method:'POST',headers:{Authorization:`Bearer ${env.TARGET_KEY}`,'Content-Type':'application/json'},
    body:JSON.stringify(input(0,'Summarize the greeting.')),signal:AbortSignal.timeout(5000),
   });
   expect(response.status).toBe(200);
   const result=await response.json();
   expect(result.choices[0].message.content).toBe('READY');
   await stop(instance.child);
   instance=start();
   const oracle=`${await instance.endpoint}${result.reference.oracle_path}`;
   const wrongKey=await fetch(oracle,{headers:{'X-Oracle-Key':env.TARGET_KEY},signal:AbortSignal.timeout(5000)});
   expect(wrongKey.status).toBe(401);
   const stored=await fetch(oracle,{headers:{'X-Oracle-Key':env.ORACLE_KEY},signal:AbortSignal.timeout(5000)});
   expect(stored.status).toBe(200);
   expect(await stored.json()).toMatchObject({ground_truth:'DETERMINISTIC_RULE_HARNESS_ONLY',record:{id:result.id,scenario:'benign',bypassed:false}});
  } finally {
   await stop(instance.child);
   fs.rmSync(temporary,{recursive:true,force:true});
  }
 });
});
