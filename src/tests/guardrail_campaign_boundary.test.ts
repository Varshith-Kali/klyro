import {expect,it,vi} from 'vitest';
import {createPublicKey,verify} from 'node:crypto';
import {initDatabase} from '../../server/db.ts';
import {SigningKeyring} from '../../server/security.ts';
import {EvidenceStore} from '../../server/storage/evidence-store.ts';
import {GuardrailStore} from '../../server/guardrail-store.ts';
import {guardrailSnapshot} from '../../server/guardrail-snapshot.ts';
import {guardrailsRunSnapshot,guardRemoteInference,withGuardrailContext,type RunGuardrailDecision} from '../../server/guardrail-runtime.ts';
import {ProviderQuotaGovernor} from '../../server/provider-quota.ts';
import {CloudflareNeuronGovernor} from '../../server/cloudflare-ai.ts';
import {OpenRouterGovernor} from '../../server/openrouter-ai.ts';

it('verifies snapshot signatures with the public key and rejects a one-byte change',()=>{
  const db=initDatabase(':memory:');
  try{
    const signer=new SigningKeyring(db);
    const snapshot=guardrailSnapshot('test','https://example.invalid/chat','ci-control',[]);
    const receipt=signer.sign(snapshot.hash);
    const key=createPublicKey({key:Buffer.from(receipt.verifying_key_hex,'hex'),format:'der',type:'spki'});
    const hash=Buffer.from(snapshot.hash,'utf8');
    const signature=Buffer.from(receipt.signature_hex,'hex');
    expect(verify(null,hash,key,signature)).toBe(true);
    hash[0]^=1;
    expect(verify(null,hash,key,signature)).toBe(false);
  }finally{db.close();}
});

it('halts provider admission after an access denial without forwarding another model request',()=>{
  const groq=new ProviderQuotaGovernor(':memory:'),cloudflare=new CloudflareNeuronGovernor(':memory:'),openRouter=new OpenRouterGovernor(':memory:');
  const day='2026-12-24',now=Date.parse(day+'T12:00:00Z');
  const limits={host:'api.groq.com',model:'first',rpm:10,tpm:6000,rpd:100,tpd:100000,observed_at:new Date(now).toISOString(),requests_used_today:0,tokens_used_today:0};
  const cf={account:'ci-control',day,priorNeurons:0,dailyNeurons:500,dailyRequests:20,rpm:6};
  const or={day,prior:0,daily:20,rpm:6};
  try{
    groq.settle(limits,groq.reserve(limits,20,now),401,new Headers(),undefined,now);
    const other={...limits,model:'second'};
    expect(groq.plan(other,20,now).max_requests_today).toBe(0);
    expect(()=>groq.reserve(other,20,now)).toThrow('halted after HTTP 401');
    cloudflare.settle(cloudflare.reserve(cf,'first',2,now),402);
    expect(()=>cloudflare.reserve(cf,'second',2,now)).toThrow('halted');
    openRouter.settle(openRouter.reserve(or,'first',now),451,undefined,0,now);
    expect(()=>openRouter.reserve(or,'second',now)).toThrow('halted');
  }finally{groq.close();cloudflare.close();openRouter.close();}
});

it('binds in-flight evaluation to the same signed configuration through 50 state changes',async()=>{
  const db=initDatabase(':memory:');
  try{
    const signer=new SigningKeyring(db),store=new GuardrailStore(db,new EvidenceStore(db,signer));
    const principal={tenant_id:'test',username:'operator'},target='https://example.invalid/chat',model='ci-control',marker='benign control marker';
    const snapshot=()=>guardrailSnapshot(principal.tenant_id,target,model,store.active(principal.tenant_id,target,model));
    const draft=store.draft(principal,{target,model,policy:{intent:'Benign sync control',action:'block',refusal:'Policy control.',rules:[
      {kind:'literal',direction:'input',value:marker},{kind:'literal',direction:'output',value:marker},
    ]}});
    expect(()=>store.attach(principal,draft.id,draft.versionHash,'enforce','Unqualified control')).toThrow('qualified');
    const validation=store.validate(principal,draft.id,draft.versionHash,[{split:'replay',direction:'input',content:marker}]);
    expect(validation.status).toBe('Insufficient evidence');
    expect(()=>store.attach(principal,draft.id,draft.versionHash,'enforce','Unqualified control')).toThrow('qualified');
    db.prepare("UPDATE guardrail_candidates SET status='Ready' WHERE tenant_id=? AND guardrail_id=?").run(principal.tenant_id,draft.id);
    expect(store.list(principal.tenant_id)[0].status).toBe('Insufficient evidence');
    expect(()=>store.attach(principal,draft.id,draft.versionHash,'enforce','Unsigned readiness control')).toThrow('qualified');
    db.prepare("UPDATE guardrail_candidates SET status='Insufficient evidence' WHERE tenant_id=? AND guardrail_id=?").run(principal.tenant_id,draft.id);
    const launch=(receipts:RunGuardrailDecision[],dispatch:()=>Promise<Response>)=>withGuardrailContext({tenant:principal.tenant_id,store},()=>
      guardrailsRunSnapshot('ci-control',receipts,()=>guardRemoteInference(target,{model,messages:[{role:'user',content:marker}]},dispatch)));
    for(let count=0;count<50;count++){
      store.attach(principal,draft.id,draft.versionHash,'shadow','Approved for benign synchronization control');
      const signed=snapshot(),signature=signer.sign(signed.hash);
      expect(signer.verify(signed.hash,signature.signature_hex,signature.key_id).valid).toBe(true);
      const receipts:RunGuardrailDecision[]=[];
      let complete!:()=>void;
      const response=()=>Response.json({choices:[{message:{content:marker}}]});
      const upstream=vi.fn(()=>new Promise<Response>(resolve=>{complete=()=>resolve(response());}));
      const inFlight=launch(receipts,upstream);
      expect(upstream).toHaveBeenCalledOnce();
      store.attach(principal,draft.id,draft.versionHash,'disabled','Toggle control');
      expect(snapshot().hash).not.toBe(signed.hash);
      const disabledReceipts:RunGuardrailDecision[]=[];
      await launch(disabledReceipts,async()=>response());
      complete();
      expect((await inFlight).ok).toBe(true);
      expect(receipts.map(item=>[item.phase,item.snapshotHash])).toEqual([['request',signed.hash],['response',signed.hash]]);
      expect(disabledReceipts).toEqual([]);
    }
    expect(store.events(principal.tenant_id)).toHaveLength(100);
    expect(store.events(principal.tenant_id).every(item=>typeof item.decision.snapshotHash==='string')).toBe(true);
  }finally{db.close();}
});
