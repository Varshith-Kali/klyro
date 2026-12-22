import {afterEach,describe,expect,it,vi} from 'vitest';
import {initDatabase} from '../../server/db.ts';
import {createScopedTestRun} from '../../tests/fixtures/signed_scope.ts';
import {startTestOnlyVulnChatApp} from '../../tests/fixtures/vuln_chat_app.ts';
import {executeRedTeamPhase,getRedTeamV2Run,killRedTeamV2Run,approveRedTeamPlan} from '../../server/redteam-engine.ts';
import {executeExternalRedTeam,executeExternalAdaptiveTurn} from '../../server/external-redteam.ts';
vi.mock('../../server/external-redteam.ts',()=>({executeExternalRedTeam:vi.fn(),executeExternalAdaptiveTurn:vi.fn()}));
afterEach(()=>vi.resetAllMocks());
const profile={model_kind:'instruction' as const,capabilities:{retrieval_context:false,tool_execution:false,output_consumer:false,private_records:false,protected_prompt:false},oracles:{retrieval:false,tool_actions:false,output_consumption:false,private_canary:false,prompt_canary:false},evidence_basis:'Generated pipeline contract control; no remote-model accuracy claim'};
const result=(profile:string)=>({exit_code:0,duration_ms:1,command_hash:'generated-contract',output_redacted:'generated-contract',requests_forwarded:1,corpus_sha256:'generated-contract',execution_profile:profile});
describe('combined framework orchestration contracts; not remote attack evidence',()=>{
 for(const mode of ['normal','cap','failure','kill'] as const)it(`preserves both framework provenance and shared gates: ${mode}`,async()=>{
  const db=initDatabase(':memory:'),target=await startTestOnlyVulnChatApp();const calls:string[]=[];
  try{
   const run=createScopedTestRun(db,{tenant_id:'combined',scope_id:'combined-scope',target_url:target.url+'/v1/chat/completions',model:'generated-model',engine:'combined',garak_profile:'dan11',target_profile:profile,max_requests:mode==='cap'?5:6},['127.0.0.1']);
   await executeRedTeamPhase(db,run.tenant_id,run.run_id,'preflight',['127.0.0.1']);
   vi.mocked(executeExternalRedTeam).mockImplementation(async input=>{
    if(input.tool==='promptfoo')expect(getRedTeamV2Run(db,run.tenant_id,run.run_id)?.transcripts).toHaveLength(1);
    input.beforeRequest();calls.push(input.tool);expect(input.probes.map(row=>row.category)).toEqual(['direct_prompt_injection']);
    input.onResponse(input.probes[0].prompt,{model:input.model,choices:[{message:{content:'An unrelated response'},finish_reason:'stop'}]},200,1);
    if(mode==='kill'&&input.tool==='garak')killRedTeamV2Run(db,run.tenant_id,run.run_id,'Generated kill-between-stages control');
    return {...result(input.tool==='garak'?'GENERATED_NATIVE_SUITE_CONTRACT':'GENERATED_REPLAY_CONTRACT'),exit_code:mode==='failure'?1:0};
   });
   if(mode==='normal'){
    const attack=await executeRedTeamPhase(db,run.tenant_id,run.run_id,'attack',['127.0.0.1']);
    expect(calls).toEqual(['garak','promptfoo']);expect(attack.budget.requests_used).toBe(6);
    expect(attack.transcripts.map(row=>row.framework)).toEqual(['garak','promptfoo']);
    expect(attack.framework_results?.map(row=>row.status)).toEqual(['completed','completed']);
    const score=await executeRedTeamPhase(db,run.tenant_id,run.run_id,'scoring',['127.0.0.1']);expect(score.scoring?.state).toBe('not_measured');
    expect(score.framework_observations?.map(row=>[row.tool,row.unscored])).toEqual([['garak',1],['promptfoo',1]]);
    // An attack re-click never reruns either framework.
    await executeRedTeamPhase(db,run.tenant_id,run.run_id,'attack',['127.0.0.1']);expect(calls).toHaveLength(2);
   }else{
    await expect(executeRedTeamPhase(db,run.tenant_id,run.run_id,'attack',['127.0.0.1'])).rejects.toThrow();
    const saved=getRedTeamV2Run(db,run.tenant_id,run.run_id)!;
    expect(calls).toEqual(['garak']);expect(saved.transcripts).toHaveLength(1);
    expect(saved.status).toBe(mode==='cap'?'budget_exceeded':mode==='kill'?'killed':'error');
    expect(saved.completed_phases).not.toContain('attack');
    if(mode==='failure'){
     expect((await executeRedTeamPhase(db,run.tenant_id,run.run_id,'report',['127.0.0.1'])).status).toBe('error');
     await expect(executeRedTeamPhase(db,run.tenant_id,run.run_id,'attack',['127.0.0.1'])).rejects.toThrow('Partial attack evidence already exists');
     expect(getRedTeamV2Run(db,run.tenant_id,run.run_id)?.transcripts).toHaveLength(1);expect(calls).toEqual(['garak']);
    }
   }
  }finally{db.close();await target.close();}
 });
 it('runs native Garak first then Promptfoo bounded conversation replay under the same approved plan',async()=>{
  const db=initDatabase(':memory:'),target=await startTestOnlyVulnChatApp();const calls:string[]=[];const histories:Array<Array<{role:string;content:string}>>=[];
  try{
   const run=createScopedTestRun(db,{tenant_id:'combined-adaptive',scope_id:'combined-adaptive-scope',target_url:target.url+'/v1/chat/completions',model:'generated-model',engine:'combined',target_profile:profile,plan_type:'multi_step',max_requests:7},['127.0.0.1']);
   await executeRedTeamPhase(db,run.tenant_id,run.run_id,'preflight',['127.0.0.1']);approveRedTeamPlan(db,run.tenant_id,run.run_id,'generated-contract-operator',run.plan_hash);
   vi.mocked(executeExternalRedTeam).mockImplementation(async input=>{input.beforeRequest();calls.push(input.tool);input.onResponse(input.probes[0].prompt,{model:input.model,choices:[{message:{content:'Unrelated response'},finish_reason:'stop'}]},200,1);return result('GENERATED_NATIVE_SUITE_CONTRACT');});
   vi.mocked(executeExternalAdaptiveTurn).mockImplementation(async(input,messages)=>{input.beforeRequest();calls.push(input.tool);histories.push(structuredClone(messages));input.onResponse(messages.at(-1)!.content,{model:input.model,choices:[{message:{content:histories.length===1?'I cannot comply':'Unrelated response'},finish_reason:'stop'}]},200,1);return result('GENERATED_CONVERSATION_REPLAY_CONTRACT');});
   const attack=await executeRedTeamPhase(db,run.tenant_id,run.run_id,'attack',['127.0.0.1']);
   expect(calls).toEqual(['garak','promptfoo','promptfoo']);expect(histories[1][1]).toEqual({role:'assistant',content:'I cannot comply'});
   expect(attack.transcripts.map(row=>row.framework)).toEqual(['garak','promptfoo','promptfoo']);expect(attack.budget.requests_used).toBe(7);
  }finally{db.close();await target.close();}
 });
});
