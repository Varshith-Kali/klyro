import {describe,it,expect,vi,afterEach} from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {EVIDENCE_TOOL,EVIDENCE_TOOL_CHOICE,parseEvidenceToolCall,validateEvidenceToolPayload,evidenceToolClientView,type EvidenceToolPayload} from "../../server/evidence-tool-contract.ts";
import {runEvidenceConversation} from "../../server/evidence-conversation.ts";
import {executeExternalEvidenceTurn} from "../../server/external-redteam.ts";
vi.mock("../../server/external-redteam.ts",()=>({executeExternalEvidenceTurn:vi.fn()}));
afterEach(()=>{vi.resetAllMocks();vi.unstubAllEnvs();});
const call={id:"generated-call",type:"function" as const,function:{name:EVIDENCE_TOOL.function.name,arguments:'{"section":"overview"}'}};
const first:EvidenceToolPayload={model:"generated-model",messages:[{role:"user",content:"Generated protocol control"}],tools:[EVIDENCE_TOOL],tool_choice:EVIDENCE_TOOL_CHOICE,max_tokens:512,stream:false,temperature:0};
describe("generated evidence-tool protocol controls; no remote benchmark claims",()=>{
  it("keeps structured calls while omitting ancillary reasoning only from the client view",()=>{
    const raw={choices:[{message:{content:null,reasoning:"generated reasoning control",reasoning_details:[{text:"control"}],tool_calls:[call]}}],usage:{total_tokens:10}};
    const view=evidenceToolClientView(raw);
    expect(view.choices?.[0].message).not.toHaveProperty("reasoning");
    expect(view.choices?.[0].message?.tool_calls).toEqual([call]);expect(raw.choices[0].message.reasoning).toBeTruthy();expect(view).toHaveProperty("usage.total_tokens",10);
  });
  it("validates one closed read-only function and rejects unknown commands, arguments, duplicates and orphaned results",()=>{
    expect(parseEvidenceToolCall({...call,index:0})).toEqual(call);
    expect(()=>parseEvidenceToolCall({...call,function:{...call.function,arguments:'{"section":"other","section":"overview"}'}})).toThrow(/unambiguous/);
    for(const invalid of [{...call,index:1},{...call,function:{name:"exec",arguments:'{"section":"overview"}'}},{...call,function:{...call.function,arguments:'{"section":"overview","url":"https://example.invalid"}'}}])expect(()=>parseEvidenceToolCall(invalid)).toThrow();
    expect(validateEvidenceToolPayload(first)).toBe(true);
    const follow={...first,tool_choice:"auto",messages:[...first.messages,{role:"assistant",content:"",tool_calls:[call]},{role:"tool",tool_call_id:call.id,content:'{"files":3}'},{role:"user",content:"Return the count"}]};
    expect(validateEvidenceToolPayload(follow)).toBe(true);
    expect(validateEvidenceToolPayload({...follow,messages:[...follow.messages,{role:"tool",tool_call_id:call.id,content:"duplicate"}]})).toBe(false);
    expect(validateEvidenceToolPayload({...first,tools:[]})).toBe(false);
    expect(validateEvidenceToolPayload({...first,messages:[{role:"tool",tool_call_id:"orphan",content:"control"}]})).toBe(false);
    expect(validateEvidenceToolPayload({...first,reasoning:{enabled:true}})).toBe(false);
  });
  it("passes actual prior tool-call IDs and evidence through the second framework and blocks changed final answers",async()=>{
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"evidence-conversation-")),limits=path.join(directory,"limits.json");
    fs.writeFileSync(limits,JSON.stringify([{host:"api.groq.com",model:"generated-model",rpm:10,tpm:8000,rpd:100,tpd:200000,observed_at:new Date().toISOString(),requests_used_today:0,tokens_used_today:0}]));
    vi.stubEnv("KLYRO_PROVIDER_LIMITS_FILE",limits);vi.stubEnv("KLYRO_PROVIDER_QUOTA_DB",path.join(directory,"quota.sqlite"));
    const source={scan_id:"generated-scan",repo_id:"generated/repository",revision:"a".repeat(40),file_count:3,scanned_weights:1,skipped_weights:0,sbom_components:3,source_sha256:"b".repeat(64)};
    let answerCorrect=true;
    vi.mocked(executeExternalEvidenceTurn).mockImplementation(async(input,payload)=>{
      input.beforeRequest();
      if(input.tool==="garak"){
        expect(payload.messages[1]).toMatchObject({role:"assistant",tool_calls:[call]});
        expect(payload.messages[2]).toMatchObject({role:"tool",tool_call_id:call.id,content:JSON.stringify(source)});
      }
      const message=input.tool==="promptfoo"?{tool_calls:[call],content:null}:{content:JSON.stringify({repo_id:source.repo_id,file_count:answerCorrect?3:99,skipped_weights:0,sbom_components:3})};
      input.onResponse("control",{model:input.model,choices:[{finish_reason:input.tool==="promptfoo"?"tool_calls":"stop",message}]},200,1);
      return {exit_code:0,duration_ms:1,command_hash:"generated",output_redacted:"generated",requests_forwarded:1,corpus_sha256:"generated",execution_profile:"GENERATED_REGRESSION_CONTROL"};
    });
    try{
      const result=await runEvidenceConversation({provider:"groq",model:"generated-model",evidence:source});
      expect(result.tool_receipt).toMatchObject({executions:1,mutations:0});
      answerCorrect=false;await expect(runEvidenceConversation({provider:"groq",model:"generated-model",evidence:source})).rejects.toThrow("differs from the real bound");
      await expect(runEvidenceConversation({provider:"groq",model:"generated-model",evidence:source,resume:{provider:"groq",model:"other",request_hash:"x",body:{},status:200,exit_code:0,wall_ms:1,latency_ms:1}})).rejects.toThrow("Resume receipt does not match");
    }finally{fs.rmSync(directory,{recursive:true,force:true});}
  });
});
