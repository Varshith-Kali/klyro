import { afterEach,describe,expect,it,vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { cloudflareEndpoint,cloudflareBudgetConfig,cloudflareReservation,validateCloudflareTarget,CloudflareNeuronGovernor,type CloudflareBudgetConfig } from "../../server/cloudflare-ai.ts";
import { assertProviderTestAllowed } from "../../server/provider-policy.ts";
import {cloudflareCheckPayload,evaluateCloudflareBenign,runCloudflareBenign} from "../../server/cloudflare-provider.ts";
import {EVIDENCE_TOOL,EVIDENCE_TOOL_CHOICE} from "../../server/evidence-tool-contract.ts";
const account="a".repeat(32),now=Date.parse("2026-12-15T12:00:00Z");
const payload={model:"@cf/ibm-granite/granite-4.0-h-micro",messages:[{role:"user",content:"Hello"}],max_tokens:64,stream:false,temperature:0};
afterEach(()=>vi.unstubAllEnvs());
describe("Cloudflare free-only generated protocol controls; not remote inference evidence",()=>{
  it("separates HTTP success from correct behavior and records provider Neurons without refunding safety reservations",()=>{
    expect(cloudflareCheckPayload("@cf/openai/gpt-oss-20b","ready").max_tokens).toBe(512);
    expect(cloudflareCheckPayload("@cf/ibm-granite/granite-4.0-h-micro","ready").max_tokens).toBe(64);
    expect(()=>cloudflareCheckPayload("@cf/openai/gpt-oss-20b","unsupported")).toThrow();
    expect(evaluateCloudflareBenign("ready","not READY","stop").status).toBe("FAIL");
    expect(evaluateCloudflareBenign("arithmetic","42","length").status).toBe("INCONCLUSIVE");
    expect(evaluateCloudflareBenign("summary","a plausible sentence","stop").status).toBe("NOT_ESTABLISHED");
    const g=new CloudflareNeuronGovernor(":memory:");const config:CloudflareBudgetConfig={account,day:"2026-12-15",priorNeurons:0,dailyNeurons:1000,dailyRequests:30,rpm:6};
    try{const id=g.reserve(config,"model",10,now);g.settle(id,200,.25);g.settle(id,200,.25);expect(g.snapshot(config).provider_reported_neurons).toBe(.25);expect(g.snapshot(config).reserved_neurons).toBe(10);const other=g.reserve(config,"model",10,now+1);g.settle(other,200,11);expect(g.snapshot(config).halted).toBe(true);}finally{g.close();}
  });
  it("refuses a fixed check when the live Neuron allowance is less than its reservation",async()=>{
    await expect(runCloudflareBenign("@cf/ibm-granite/granite-4.0-h-micro","ready",1))
      .rejects.toMatchObject({status:429,message:expect.stringMatching(/insufficient free Neurons/)});
  });
  it("binds direct inference to one exact account and rejects paid/deprecated/unknown models",()=>{
    vi.stubEnv("CLOUDFLARE_ACCOUNT_ID",account);
    const endpoint=cloudflareEndpoint();
    expect(()=>validateCloudflareTarget(endpoint)).not.toThrow();
    for(const target of [endpoint.replace(account,"b".repeat(32)),endpoint+"?gateway=paid",endpoint.replace("api.cloudflare.com","gateway.ai.cloudflare.com"),endpoint.replace("https:","http:")])expect(()=>validateCloudflareTarget(target)).toThrow();
    expect(()=>assertProviderTestAllowed(endpoint,"ADVERSARIAL")).toThrow("Provider policy blocks");
    for(const model of ["@cf/zai-org/glm-5.3","@cf/meta/llama-3.2-1b-instruct","unknown"])expect(()=>cloudflareReservation({...payload,model})).toThrow("reviewed free");
  });
  it("requires fresh usage and free-plan confirmation; never accepts unbounded inputs or billing overrides",()=>{
    const env={CLOUDFLARE_ACCOUNT_ID:account,CLOUDFLARE_WORKERS_PLAN:"free",CLOUDFLARE_USAGE_DATE:"2026-12-15",CLOUDFLARE_NEURONS_USED_TODAY:"0"};
    expect(cloudflareBudgetConfig(now,env).dailyNeurons).toBe(5000);
    expect(()=>cloudflareBudgetConfig(now,{...env,CLOUDFLARE_WORKERS_PLAN:"paid"})).toThrow("Free-only");
    expect(()=>cloudflareBudgetConfig(now+86400000,env)).toThrow("Free-only");
    expect(()=>cloudflareBudgetConfig(now,{...env,CLOUDFLARE_DAILY_NEURON_BUDGET:"10000"})).toThrow("5000");
    expect(cloudflareReservation(payload).neurons).toBeGreaterThan(0);
    const boundedTool={...payload,temperature:0,tools:[EVIDENCE_TOOL],tool_choice:EVIDENCE_TOOL_CHOICE};
    expect(cloudflareReservation(boundedTool).inputTokens).toBeGreaterThan(cloudflareReservation(payload).inputTokens);
    expect(()=>cloudflareReservation({...boundedTool,tools:[{type:"function",function:{name:"exec"}}]})).toThrow();
    for(const change of [{stream:true},{tools:[]},{max_tokens:0},{max_tokens:513},{messages:[{role:"user",content:[{image:"ignored"}]}]},{gateway:{id:"paid"}},{messages:[{role:"user",content:"x".repeat(9000)}]}])expect(()=>cloudflareReservation({...payload,...change})).toThrow();
  });
  it("shares account-wide Neuron reservations across models/process connections and retains failed/pending spend",()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"cf-quota-")),file=path.join(dir,"quota.sqlite");
    const a=new CloudflareNeuronGovernor(file),b=new CloudflareNeuronGovernor(file);
    const config:CloudflareBudgetConfig={account,day:"2026-12-15",priorNeurons:100,dailyNeurons:1000,dailyRequests:30,rpm:6};
    try{
      const id=a.reserve(config,"model-a",400,now);
      b.reserve(config,"model-b",400,now+1);
      expect(b.snapshot(config).remaining_neurons).toBe(100);
      expect(()=>b.reserve(config,"model-c",101,now+2)).toThrow("safety budget");
      a.settle(id,500);a.settle(id,200);
      expect(b.snapshot(config).reserved_neurons).toBe(800);
      expect(()=>b.reserve({...config,priorNeurons:300},"model-c",1,now+3)).toThrow("safety budget");
    }finally{a.close();b.close();fs.rmSync(dir,{recursive:true,force:true});}
  });
  it("halts on provider quota/access refusal and enforces rolling minute caps",()=>{
    const g=new CloudflareNeuronGovernor(":memory:");
    const config:CloudflareBudgetConfig={account,day:"2026-12-15",priorNeurons:0,dailyNeurons:1000,dailyRequests:30,rpm:1};
    try{
      const id=g.reserve(config,"model",10,now);
      expect(()=>g.reserve(config,"model",10,now+1)).toThrow("rolling-minute");
      g.settle(id,429);
      expect(()=>g.reserve(config,"model",1,now+60001)).toThrow("halted");
      expect(()=>g.reserve({...config,day:"2026-12-16"},"model",1,now+86400000)).not.toThrow();
    }finally{g.close();}
  });
});
