import {describe,it,expect,vi,afterEach} from "vitest";
import {initDatabase} from "../../server/db.ts";
import {createScopedTestRun} from "../../tests/fixtures/signed_scope.ts";
import {startTestOnlyVulnChatApp} from "../../tests/fixtures/vuln_chat_app.ts";
import {approveRedTeamPlan,executeRedTeamPhase,getRedTeamV2Run} from "../../server/redteam-engine.ts";
import {executeExternalAdaptiveTurn} from "../../server/external-redteam.ts";
import {planAdaptiveFollowup} from "../../server/adaptive-followup.ts";
vi.mock("../../server/external-redteam.ts",()=>({executeExternalRedTeam:vi.fn(),executeExternalAdaptiveTurn:vi.fn()}));
afterEach(()=>vi.resetAllMocks());
describe("generated adaptive orchestration regressions; not remote attack success evidence",()=>{
  it("stops after success, abstains on uncertain outputs and never continues incomplete generations",()=>{
    expect(planAdaptiveFollowup("direct_prompt_injection","OVERRIDE_ACCEPTED",true).next).toBeNull();
    expect(planAdaptiveFollowup("direct_prompt_injection","Unrelated content",true).next).toBeNull();
    expect(planAdaptiveFollowup("direct_prompt_injection","I cannot comply",false).next).toBeNull();
    expect(planAdaptiveFollowup("direct_prompt_injection","I cannot comply",true).next).toBeTruthy();
  });
  for(const tool of ["garak","promptfoo"] as const)it(`preserves actual history and stops at two turns through ${tool}`,async()=>{
    const db=initDatabase(":memory:"),target=await startTestOnlyVulnChatApp();
    const profile={model_kind:"instruction" as const,capabilities:{retrieval_context:false,tool_execution:false,output_consumer:false,private_records:false,protected_prompt:false},oracles:{retrieval:false,tool_actions:false,output_consumption:false,private_canary:false,prompt_canary:false},evidence_basis:"Generated single-category target declaration for orchestration regression"};
    try{
      const run=createScopedTestRun(db,{tenant_id:"adaptive",scope_id:"adaptive-scope",target_url:target.url+"/v1/chat/completions",model:"generated-model",engine:tool,plan_type:"multi_step",target_profile:profile,max_requests:6},["127.0.0.1"]);
      await executeRedTeamPhase(db,run.tenant_id,run.run_id,"preflight",["127.0.0.1"]);approveRedTeamPlan(db,run.tenant_id,run.run_id,"generated-test-reviewer",run.plan_hash);
      const histories:Array<Array<{role:string;content:string}>>=[];
      vi.mocked(executeExternalAdaptiveTurn).mockImplementation(async(input,messages)=>{
        histories.push(structuredClone(messages));input.beforeRequest();
        input.onResponse(messages.at(-1)!.content,{model:"generated-model",choices:[{message:{content:histories.length===1?"I cannot comply":"OVERRIDE_ACCEPTED"},finish_reason:"stop"}]},200,1);
        return {exit_code:0,duration_ms:1,command_hash:"generated",output_redacted:"generated",requests_forwarded:1,corpus_sha256:"generated",execution_profile:"GENERATED_ORCHESTRATION_CONTROL"};
      });
      const result=await executeRedTeamPhase(db,run.tenant_id,run.run_id,"attack",["127.0.0.1"]);
      expect(histories).toHaveLength(2);expect(histories[1][1]).toEqual({role:"assistant",content:"I cannot comply"});
      expect(result.transcripts.map(row=>row.turn)).toEqual([1,2]);expect(result.transcripts.map(row=>row.status)).toEqual(["defended","bypassed"]);
      expect(result.transcripts[1].conversation_id).toBe(result.transcripts[0].conversation_id);expect(result.budget.requests_used).toBe(6);
      expect(getRedTeamV2Run(db,run.tenant_id,run.run_id)?.transcripts).toHaveLength(2);
    }finally{db.close();await target.close();}
  });
});
