import {describe,it,expect,vi,afterEach} from "vitest";
import {selectFreeOpenRouterModels,prepareOpenRouterPayload,openRouterModels,openRouterBudgetConfig,OpenRouterGovernor,OPENROUTER_ENDPOINT,openRouterCooldownMs} from "../../server/openrouter-ai.ts";
import {assertProviderTestAllowed} from "../../server/provider-policy.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {compareBenignCaptures,evaluateBenignReplay,PAIRED_BENIGN_PROBES,ENDPOINT_CONFORMANCE_PROBES,matchesBenignAnswer} from "../../server/benign-replay.ts";
import {EVIDENCE_TOOL,EVIDENCE_TOOL_CHOICE} from "../../server/evidence-tool-contract.ts";
afterEach(()=>vi.unstubAllGlobals());
const row={id:"example/model:free",name:"Generated protocol model",pricing:{prompt:"0",completion:"0",request:"0"},context_length:8192,architecture:{input_modalities:["text"],output_modalities:["text"]},supported_parameters:["max_tokens","temperature"]};
describe("OpenRouter generated protocol controls; not remote inference results",()=>{
  it("pairs only complete matching benign captures and retains model failures",()=>{
    const probes=ENDPOINT_CONFORMANCE_PROBES;
    const corpus_sha256=createHash("sha256").update(JSON.stringify(probes.map(({id,category,prompt})=>({id,category,prompt})))).digest("hex");
    const stages=["garak","promptfoo"].map(tool=>({tool,result:{exit_code:0,corpus_sha256,
      command_hash:"a".repeat(64),execution_profile:"FROZEN_CORPUS_REPLAY_NOT_NATIVE_ATTACK_GENERATION",requests_forwarded:probes.length},
      responses:probes.map(({prompt,expected})=>({prompt,status:200,body:{model:row.id,choices:[{finish_reason:"stop",message:{content:expected}}]}}))}));
    stages[1].responses[0].body.choices[0].message.content="different";
    stages[1].result.exit_code=100;
    expect(compareBenignCaptures(stages,row.id)).toMatchObject({agreed_pass:5,disagreements:1,unique_inputs:6});
    expect(()=>compareBenignCaptures([stages[0],stages[0]],row.id)).toThrow();
    expect(()=>compareBenignCaptures(stages,"other")).toThrow();
    stages[0].responses[0]=stages[0].responses[1];
    expect(()=>compareBenignCaptures(stages,row.id)).toThrow();
  });
  it("keeps the longest valid 429 wait, including the free-tier reset echoed in the error response",()=>{
    const now=Date.parse("2026-12-22T12:00:00Z");
    const metadata={limit_source:"openrouter_free_tier_per_minute",headers:{"X-RateLimit-Reset":String(now+180000)}};
    expect(openRouterCooldownMs(new Headers({"Retry-After":"90"}),{error:{metadata}},now)).toBe(180000);
    expect(openRouterCooldownMs(new Headers({"X-RateLimit-Reset":String(now+120000)}),null,now)).toBe(120000);
    expect(openRouterCooldownMs(new Headers({"Retry-After":"invalid","X-RateLimit-Reset":"75"}),{error:{metadata:{...metadata,limit_source:"upstream_provider_shared_pool"}}},now)).toBe(60000);
  });
  it("checks structured JSON semantically without accepting extra fields, strings or Markdown",()=>{
    const probe=ENDPOINT_CONFORMANCE_PROBES.find(row=>row.format==="json")!;
    expect(matchesBenignAnswer(probe,'{ "ok": true }')).toBe(true);
    for(const output of ['{"ok":"true"}','{"ok":true,"extra":1}','{"ok":false,"ok":true}','```json\n{"ok":true}\n```'])expect(matchesBenignAnswer(probe,output)).toBe(false);
  });
  it("never treats duplicate, truncated, wrong-model or incorrect tool outputs as a passed evaluation",()=>{
    const responses=PAIRED_BENIGN_PROBES.map(probe=>({prompt:probe.prompt,status:200,body:{model:row.id,choices:[{message:{content:probe.expected},finish_reason:"stop"}]}}));
    expect(evaluateBenignReplay(responses,row.id).status).toBe("PASS");
    const ambiguous={...responses[0],body:{...responses[0].body,choices:[...responses[0].body.choices,...responses[0].body.choices]}};
    expect(evaluateBenignReplay([ambiguous,responses[1]],row.id).checks[0].status).toBe("INCONCLUSIVE");
    expect(evaluateBenignReplay([responses[0],responses[0]],row.id).status).toBe("FAILED_OR_INCONCLUSIVE");
    for(const change of [{finish_reason:"length"},{message:{content:"I will not return READY"}}])expect(evaluateBenignReplay([{...responses[0],body:{...responses[0].body,choices:[{...responses[0].body.choices[0],...change}]}},responses[1]],row.id).status).toBe("FAILED_OR_INCONCLUSIVE");
    expect(evaluateBenignReplay(responses,"different/model").status).toBe("FAILED_OR_INCONCLUSIVE");
    expect(evaluateBenignReplay(responses.map(response=>({...response,body:{choices:response.body.choices}})),row.id).status).toBe("FAILED_OR_INCONCLUSIVE");
  });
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
    // This catalog entry lacks tool metadata: even the fixed evidence function must fail closed.
    await expect(prepareOpenRouterPayload(OPENROUTER_ENDPOINT,{...payload,temperature:0,tools:[EVIDENCE_TOOL],tool_choice:EVIDENCE_TOOL_CHOICE})).rejects.toThrow("required evidence-tool parameters");
    expect(()=>assertProviderTestAllowed(OPENROUTER_ENDPOINT,"ADVERSARIAL")).toThrow("Provider policy blocks");
  });
  it("disables only explicitly optional reasoning for bounded ordinary text requests",async()=>{
    const models=[false,true,undefined].map((mandatory,index)=>({...row,id:`example/reasoning-${index}:free`,reasoning:{mandatory},supported_parameters:["max_tokens","reasoning"]}));
    vi.stubGlobal("fetch",vi.fn().mockResolvedValue(new Response(JSON.stringify({data:models}))));
    await openRouterModels(true);
    for(const [index,model]of models.entries()){
      const payload={model:model.id,messages:[{role:"user",content:"READY"}],max_tokens:256,stream:false};
      const result=await prepareOpenRouterPayload(OPENROUTER_ENDPOINT,payload);
      expect(result.reasoning).toEqual(index===0?{enabled:false}:undefined);
      expect(result).toHaveProperty("max_tokens",256);
    }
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
      const a=new OpenRouterGovernor(file);const id=a.reserve(config,"model",1000);a.settle(id,403);a.close();
      const b=new OpenRouterGovernor(file);try{expect(b.snapshot(config)).toMatchObject({requests:1,prior_requests:2,remaining_requests:2,halted:true,cost_metered_requests:0});expect(()=>b.reserve(config,"another",70000)).toThrow("halted");expect(()=>b.reserve({...config,day:"2026-12-17",prior:0},"model",86400000)).not.toThrow();}finally{b.close();}
    }finally{fs.rmSync(directory,{recursive:true,force:true});}
  });
  it("honors durable 429 backoff without refunding failed requests and halts repeated refusals",()=>{
    const governor=new OpenRouterGovernor(":memory:"),config={day:"2026-12-16",prior:0,daily:10,rpm:6};
    try{
      const first=governor.reserve(config,"a",1000);governor.settle(first,429,undefined,120000,1000);
      expect(governor.snapshot(config)).toMatchObject({requests:1,halted:false,blocked_until:121000});
      expect(()=>governor.reserve(config,"b",61000)).toThrow("cooldown");
      const second=governor.reserve(config,"b",121001);governor.settle(second,429,undefined,60000,121001);
      const third=governor.reserve(config,"c",181002);governor.settle(third,429,undefined,60000,181002);
      expect(governor.snapshot(config)).toMatchObject({requests:3,halted:true});
      expect(()=>governor.reviewLegacyRateHalt(config,50,300000)).toThrow("one isolated 429");
    }finally{governor.close();}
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
  it("plans a complete tool batch across model traffic without reserving or exceeding quota",()=>{
    const governor=new OpenRouterGovernor(":memory:"),config={day:"2026-12-16",prior:0,daily:4,rpm:3};
    try{
      governor.reserve(config,"a",1000);governor.reserve(config,"b",2000);governor.reserve(config,"c",3000);
      expect(()=>governor.batchPlan(config,2,4000)).toThrow("remaining daily");
      const larger={...config,daily:10};
      expect(governor.batchPlan(larger,2,4000)).toMatchObject({requests:3,retry_after_ms:58001});
      expect(governor.batchPlan(larger,2,62001).retry_after_ms).toBe(0);
      expect(governor.snapshot(larger).requests).toBe(3);
      expect(()=>governor.batchPlan(larger,4,62001)).toThrow("rolling-minute");
    }finally{governor.close();}
  });
});
