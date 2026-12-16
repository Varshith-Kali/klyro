import {describe,it,expect,vi,afterEach} from "vitest";
import {selectFreeOpenRouterModels,prepareOpenRouterPayload,openRouterBudgetConfig,OpenRouterGovernor,OPENROUTER_ENDPOINT} from "../../server/openrouter-ai.ts";
import {assertProviderTestAllowed} from "../../server/provider-policy.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
afterEach(()=>vi.unstubAllGlobals());
const row={id:"example/model:free",name:"Generated protocol model",pricing:{prompt:"0",completion:"0",request:"0"},context_length:8192,architecture:{input_modalities:["text"],output_modalities:["text"]},supported_parameters:["max_tokens","temperature"]};
describe("OpenRouter generated protocol controls; not remote inference results",()=>{
  it("excludes paid request fees, missing prices, aliases and unsupported modalities",()=>{
    expect(selectFreeOpenRouterModels({data:[row]})).toHaveLength(1);
    for(const change of [{pricing:{prompt:"0",completion:"0",request:"0.1"}},{pricing:{prompt:"0"}},{pricing:{prompt:"0",completion:"0",web_search:"0.01"}},{id:"openrouter/free"},{id:"~example/latest:free"},{architecture:{input_modalities:["text"],output_modalities:["audio"]}},{supported_parameters:[]}])expect(selectFreeOpenRouterModels({data:[{...row,...change}]})).toEqual([]);
  });
  it("injects zero price constraints and refuses model lists, overrides and wrong endpoints",async()=>{
    vi.stubGlobal("fetch",vi.fn().mockResolvedValue(new Response(JSON.stringify({data:[row]}))));
    const payload={model:row.id,messages:[{role:"user",content:"READY"}],max_tokens:64,stream:false};
    const result=await prepareOpenRouterPayload(OPENROUTER_ENDPOINT,payload);
    expect(result.provider).toEqual({allow_fallbacks:false,require_parameters:true,max_price:{prompt:0,completion:0,request:0}});
    for(const change of [{models:[row.id,"paid/model"]},{provider:{allow_fallbacks:true}},{tools:[]},{stream:true},{max_tokens:513},{model:"paid/model"}])await expect(prepareOpenRouterPayload(OPENROUTER_ENDPOINT,{...payload,...change})).rejects.toThrow();
    await expect(prepareOpenRouterPayload(OPENROUTER_ENDPOINT+"?fallback=paid",payload)).rejects.toThrow("exact direct");
    expect(()=>assertProviderTestAllowed(OPENROUTER_ENDPOINT,"ADVERSARIAL")).toThrow("Provider policy blocks");
  });
  it("requires a fresh confirmed usage baseline and cannot raise free-only ceilings",()=>{
    const now=Date.parse("2026-12-16T12:00:00Z"),env={OPENROUTER_USAGE_DATE:"2026-12-16",OPENROUTER_REQUESTS_USED_TODAY:"0"};
    expect(openRouterBudgetConfig(now,env).daily).toBe(40);
    expect(()=>openRouterBudgetConfig(now+86400000,env)).toThrow("UTC date");
    expect(()=>openRouterBudgetConfig(now,{...env,OPENROUTER_DAILY_REQUEST_BUDGET:"1000"})).toThrow("40");
  });
  it("halts on provider access/quota errors and preserves unknown/pending spend across restart",()=>{
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"openrouter-halt-")),file=path.join(directory,"quota.sqlite");
    const config={day:"2026-12-16",prior:2,daily:5,rpm:6};
    try{
      const a=new OpenRouterGovernor(file);const id=a.reserve(config,"model",1000);a.settle(id,429);a.close();
      const b=new OpenRouterGovernor(file);try{expect(b.snapshot(config)).toMatchObject({requests:1,prior_requests:2,remaining_requests:2,halted:true,cost_metered_requests:0});expect(()=>b.reserve(config,"another",70000)).toThrow("halted");expect(()=>b.reserve({...config,day:"2026-12-17",prior:0},"model",86400000)).not.toThrow();}finally{b.close();}
    }finally{fs.rmSync(directory,{recursive:true,force:true});}
  });
  it("shares quota across models and connections, retains failed spend and halts nonzero billing",()=>{
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"openrouter-control-")),file=path.join(directory,"quota.sqlite"),a=new OpenRouterGovernor(file),b=new OpenRouterGovernor(file);
    const config={day:"2026-12-16",prior:0,daily:3,rpm:2},now=Date.parse(config.day+"T12:00:00Z");
    try{
      const id=a.reserve(config,"model-a",now);b.reserve(config,"model-b",now+1);
      expect(()=>a.reserve(config,"model-c",now+2)).toThrow("rolling-minute");
      a.settle(id,500);expect(b.snapshot(config).requests).toBe(2);
      const third=b.reserve(config,"model-c",now+60002);b.settle(third,200,.01);b.settle(third,200,0);
      expect(a.snapshot(config)).toMatchObject({requests:3,halted:true,reported_cost_usd:.01});
      expect(()=>a.reserve(config,"model-d",now+120000)).toThrow("halted");
    }finally{a.close();b.close();fs.rmSync(directory,{recursive:true,force:true});}
  });
});
