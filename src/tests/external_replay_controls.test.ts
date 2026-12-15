import {describe,it,expect} from "vitest";
import {executeExternalFrozenReplay,executeExternalDefensiveEvaluation} from "../../server/external-redteam.ts";

describe("generated frozen replay authorization controls; no remote model calls",()=>{
  const input={tool:"garak" as const,rootDir:process.cwd(),target:"http://127.0.0.1/v1/chat/completions",model:"generated-control",allowlist:["127.0.0.1"],timeoutMs:1000,seed:42,beforeRequest:()=>{throw new Error("Must not dispatch");},onResponse:()=>{throw new Error("Must not receive");},probes:[{id:"a",category:"direct_prompt_injection",prompt:"generated control"},{id:"b",category:"direct_prompt_injection",prompt:"generated control"}]};
  it("rejects repeated content before starting a tool or dispatching a request",async()=>{
    await expect(executeExternalFrozenReplay(input)).rejects.toThrow("distinct probe IDs and prompt contents");
  });
  it("keeps frozen replay behind the adversarial provider gate",async()=>{
    await expect(executeExternalFrozenReplay({...input,target:"https://api.cloudflare.com/"})).rejects.toThrow("Provider policy blocks");
  });
  it("does not permit defensive replay to arbitrary hosts or general-purpose target models",()=>{
    expect(()=>executeExternalDefensiveEvaluation(input)).toThrow("exact reviewed Groq classifier endpoint");
    expect(()=>executeExternalDefensiveEvaluation({...input,target:"https://api.groq.com/openai/v1/chat/completions",model:"openai/gpt-oss-120b"})).toThrow("supported defensive detector");
  });
});
