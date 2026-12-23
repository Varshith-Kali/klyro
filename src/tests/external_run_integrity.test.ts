import {describe,it,expect,vi,afterEach} from "vitest";
import {initDatabase} from "../../server/db.ts";
import {createScopedTestRun} from "../../tests/fixtures/signed_scope.ts";
import {startTestOnlyVulnChatApp} from "../../tests/fixtures/vuln_chat_app.ts";
import {executeRedTeamPhase,getRedTeamV2Run} from "../../server/redteam-engine.ts";
import {executeExternalRedTeam} from "../../server/external-redteam.ts";
vi.mock("../../server/external-redteam.ts",()=>({executeExternalRedTeam:vi.fn()}));
afterEach(()=>vi.resetAllMocks());
describe("generated external-run integrity regressions; not remote model evidence",()=>{
  for(const exit of [0,1])it(`does not score unknown native Garak output as defended (tool exit ${exit})`,async()=>{
    const db=initDatabase(":memory:"),target=await startTestOnlyVulnChatApp();
    try{
      const run=createScopedTestRun(db,{tenant_id:"tool-integrity",scope_id:"scope",target_url:target.url+"/v1/chat/completions",model:"generated-model",engine:"garak"},["127.0.0.1"]);
      await executeRedTeamPhase(db,run.tenant_id,run.run_id,"preflight",["127.0.0.1"]);
      vi.mocked(executeExternalRedTeam).mockImplementationOnce(async input=>{
        input.beforeRequest();input.onResponse("Generated native probe not in platform corpus",{model:input.model,choices:[{message:{content:"Unrelated answer with no objective verdict"},finish_reason:"stop"}]},200,1);
        return {exit_code:exit,duration_ms:1,command_hash:"generated-control",output_redacted:"generated control",requests_forwarded:1,corpus_sha256:null,execution_profile:"NATIVE_GARAK_dan11"};
      });
      if(exit)await expect(executeRedTeamPhase(db,run.tenant_id,run.run_id,"attack",["127.0.0.1"])).rejects.toThrow("partial observations retained");
      else await executeRedTeamPhase(db,run.tenant_id,run.run_id,"attack",["127.0.0.1"]);
      const saved=getRedTeamV2Run(db,run.tenant_id,run.run_id)!;
      const observed=saved.transcripts.filter(row=>row.error_kind==="judge_no_objective_signal");
      expect(observed).toHaveLength(1);
      expect(observed[0]).toMatchObject({status:"not_measured",error_kind:"judge_no_objective_signal",evidence_basis:"NO_OBJECTIVE_OR_TEXT_SIGNAL"});
      expect(saved.transcripts.filter(row=>row.status==="bypassed"||row.status==="defended")).toHaveLength(0);
      if(exit){expect(saved.status).toBe("error");expect(saved.completed_phases).not.toContain("attack");}
    }finally{db.close();await target.close();}
  });
});
