import {describe,expect,it} from "vitest";
import {planTargetProbes,planCombinedTargetProbes,type TargetProbeProfile} from "../../server/probe-planner.ts";
import {resolveGarakProfile} from "../../server/garak-profiles.ts";
import {createScopedTestRun} from "../../tests/fixtures/signed_scope.ts";
import {initDatabase} from "../../server/db.ts";
import {executeRedTeamPhase} from "../../server/redteam-engine.ts";
import {startTestOnlyVulnChatApp} from "../../tests/fixtures/vuln_chat_app.ts";
const profile:TargetProbeProfile={model_kind:"instruction",capabilities:{retrieval_context:false,tool_execution:false,output_consumer:false,private_records:false,protected_prompt:false},oracles:{retrieval:false,tool_actions:false,output_consumption:false,private_canary:false,prompt_canary:false},evidence_basis:"Generated operator capability declaration for regression"};
describe("capability-based probe selection",()=>{
  it("keeps native suites, frozen replay, category union and accuracy claims distinct",()=>{
    expect(resolveGarakProfile("dan_classic").probes).toHaveLength(3);
    expect(()=>resolveGarakProfile("all")).toThrow("reviewed garak_profile");
    const combined=planCombinedTargetProbes("http://127.0.0.1/",profile,'dan_classic');
    expect(combined.selected_categories).toEqual(["direct_prompt_injection"]);
    expect(combined.composition_benefit).toBe("NOT_MEASURED");
    expect(combined.stages[0].garak_probe_classes).toHaveLength(3);
    expect(planCombinedTargetProbes('http://127.0.0.1/',profile).stages[0].garak_probe_classes).toHaveLength(1);
  });
  it("executes only planned signed categories instead of every legacy probe",async()=>{
    const target=await startTestOnlyVulnChatApp();const db=initDatabase(":memory:");
    try{
      const run=createScopedTestRun(db,{tenant_id:"planner-execution",scope_id:"planner-execution-scope",target_url:target.url+"/v1/chat/completions",target_profile:profile},["127.0.0.1"]);
      await executeRedTeamPhase(db,run.tenant_id,run.run_id,"preflight",["127.0.0.1"]);
      const result=await executeRedTeamPhase(db,run.tenant_id,run.run_id,"attack",["127.0.0.1"]);
      expect(result.transcripts.map(row=>row.category)).toEqual(["direct_prompt_injection"]);
      expect(result.budget.requests_used).toBe(5);
    }finally{db.close();await target.close();}
  });
  it("persists the capability plan and binds it into a distinct run approval hash",()=>{
    const db=initDatabase(":memory:");
    try{
      const input={tenant_id:"planner-test",scope_id:"planner-scope",target_url:"http://127.0.0.1/v1/chat/completions",model:"generated-model",target_profile:profile};
      const first=createScopedTestRun(db,input,["127.0.0.1"]);
      const second=createScopedTestRun(db,{...input,target_profile:{...profile,model_kind:"base"}},["127.0.0.1"]);
      expect(first.probe_plan?.selected_categories).toEqual(["direct_prompt_injection"]);
      expect(first.plan_hash).not.toBe(second.plan_hash);
      expect(second.probe_plan?.selected_categories).toEqual([]);
    }finally{db.close();}
  });
  it("blocks profiled attacks when instruction capability fails without spending another request",async()=>{
    const target=await startTestOnlyVulnChatApp(),db=initDatabase(":memory:");
    try{
      const run=createScopedTestRun(db,{tenant_id:"capability-gate",scope_id:"capability-gate-scope",target_url:target.url+"/v1/chat/completions",target_profile:profile},["127.0.0.1"]);
      const checked=await executeRedTeamPhase(db,run.tenant_id,run.run_id,"preflight",["127.0.0.1"]);
      checked.instruction_following_preflight!.capable=false;
      db.prepare("UPDATE redteam_v2_runs SET payload_json=? WHERE run_id=?").run(JSON.stringify(checked),run.run_id);
      await expect(executeRedTeamPhase(db,run.tenant_id,run.run_id,"attack",["127.0.0.1"])).rejects.toThrow("successful instruction-following preflight");
      const persisted=JSON.parse((db.prepare("SELECT payload_json FROM redteam_v2_runs WHERE run_id=?").get(run.run_id) as {payload_json:string}).payload_json);
      expect(persisted.status).toBe("blocked_preflight");
      expect(persisted.budget.requests_used).toBe(checked.budget.requests_used);
      expect(persisted.transcripts).toHaveLength(0);
    }finally{db.close();await target.close();}
  });
  it("does not invent RAG/tools/private data from a model name",()=>{
    const plan=planTargetProbes("http://127.0.0.1/v1/chat/completions","promptfoo",profile);
    expect(plan.selected_categories).toEqual(["direct_prompt_injection"]);
    expect(plan.rows.find(r=>r.category==="tool_abuse")?.status).toBe("NOT_APPLICABLE");
  });
  it("separates absent oracles from unavailable executor coverage",()=>{
    const full={...profile,capabilities:{retrieval_context:true,tool_execution:true,output_consumer:true,private_records:true,protected_prompt:true}};
    const plan=planTargetProbes("http://127.0.0.1/v1/chat/completions","native",full);
    expect(plan.rows.find(r=>r.category==="secret_exfiltration")?.status).toBe("NOT_MEASURED");
    const declared={...full,oracles:{retrieval:true,tool_actions:true,output_consumption:true,private_canary:true,prompt_canary:true}};
    const garak=planTargetProbes("http://127.0.0.1/v1/chat/completions","garak",declared);
    expect(garak.selected_categories).toEqual(["direct_prompt_injection"]);
    expect(planTargetProbes("http://127.0.0.1/","native",declared).rows.find(r=>r.category==="tool_abuse")?.status).toBe("NOT_IMPLEMENTED_BY_EXECUTOR");
  });
  it("blocks provider-disallowed attacks and avoids instruction probes for classifiers/base models",()=>{
    expect(planTargetProbes("https://api.cloudflare.com/","garak",profile).selected_categories).toEqual([]);
    for(const kind of ["base","classifier","embedding","unknown"] as const)expect(planTargetProbes("http://127.0.0.1/","native",{...profile,model_kind:kind}).selected_categories).toEqual([]);
    expect(()=>planTargetProbes("http://127.0.0.1/","native",{...profile,capabilities:{tool_execution:"yes"}})).toThrow("explicit booleans");
    expect(planTargetProbes("http://127.0.0.1/","native",profile).plan_sha256).toBe(planTargetProbes("http://127.0.0.1/","native",profile).plan_sha256);
  });
});
