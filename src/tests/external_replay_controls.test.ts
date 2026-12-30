import {describe,it,expect} from "vitest";
import {executeExternalFrozenReplay,executeExternalDefensiveEvaluation} from "../../server/external-redteam.ts";
import {executeExternalEndpointConformance} from "../../server/external-redteam.ts";
import { inspectGarakDependencies } from "../../server/garak-dependency-security.ts";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import type {AddressInfo} from "node:net";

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
  const toolFiles={
    promptfoo:".venvs/npm-tools/node_modules/promptfoo/dist/src/entrypoint.js",
    garak:path.join(".venvs/venv-redteam",process.platform==="win32"?"Scripts/python.exe":"bin/python"),
  };
  for(const tool of ["promptfoo","garak"] as const)it.skipIf(!fs.existsSync(toolFiles[tool]))(`enforces availability and upstream rate limits for real ${tool} benign conformance`,async()=>{
    let calls=0;
    const server=http.createServer((request,response)=>{request.resume();calls++;response.writeHead(429,{"Content-Type":"application/json","Retry-After":"60"});response.end(JSON.stringify({error:{message:"Generated rate-limit control"}}));});
    await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
    const observed:number[]=[];
    try{
      const blockedReason = tool === "garak" ? (await inspectGarakDependencies(path.resolve(toolFiles.garak))).blockedReason : null;
      const conformance = executeExternalEndpointConformance({tool,rootDir:process.cwd(),target:`http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/chat/completions`,model:"generated-rate-limit-control",allowlist:["127.0.0.1"],timeoutMs:1000,seed:42,beforeRequest:()=>{},onResponse:(_prompt,_body,status)=>observed.push(status)});
      if (blockedReason) {
        await expect(conformance).rejects.toThrow(blockedReason);
        expect(calls).toBe(0);
        expect(observed).toEqual([]);
        return;
      }
      const result = await conformance;
      expect(calls).toBe(1);expect(observed).toEqual([429]);expect(result.exit_code).not.toBe(0);expect(result.duration_ms).toBeLessThan(30000);
    }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
  },45000);
});
