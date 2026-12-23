import {describe,it,expect,vi,afterEach} from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {refreshOpenRouterUsage} from "../../server/openrouter-usage.ts";
import {OpenRouterGovernor} from "../../server/openrouter-ai.ts";
afterEach(()=>vi.unstubAllGlobals());

describe("generated provider metadata controls; no remote inference",()=>{
 const fixture=()=>{
   const root=fs.mkdtempSync(path.join(os.tmpdir(),"usage-control-")),file=path.join(root,".env");
   fs.writeFileSync(file,"KEEP_EXISTING_VALUE=retained\nOPENROUTER_DAILY_REQUEST_BUDGET=40\nOPENROUTER_USAGE_DATE=old\n");
   return {root,file,env:{OPENROUTER_API_KEY:"generated-control-value",KLYRO_PROVIDER_QUOTA_DB:path.join(root,"quota.sqlite")}};
 };
 it("uses actual request-count fields and preserves unrelated configuration and caps",async()=>{
  const f=fixture();try{
   const request=vi.fn().mockResolvedValue(new Response(JSON.stringify({data:{is_free_tier:true,free_model_daily_requests:{used:3,limit:50,remaining:47}}})));vi.stubGlobal("fetch",request);
   const result=await refreshOpenRouterUsage(f.root,f.env);expect(result).toMatchObject({used:3,inference_sent:false,caps_changed:false});
   const text=fs.readFileSync(f.file,"utf8");expect(text).toContain("KEEP_EXISTING_VALUE=retained");expect(text).toContain("OPENROUTER_DAILY_REQUEST_BUDGET=40");expect(text).toContain("OPENROUTER_REQUESTS_USED_TODAY=3");
   expect(request.mock.calls[0][0]).toBe("https://openrouter.ai/api/v1/key");expect(request).toHaveBeenCalledTimes(1);
  }finally{fs.rmSync(f.root,{recursive:true,force:true});}
 });
 it("refuses monetary, inconsistent or paid-tier metadata without modifying the baseline",async()=>{
  const f=fixture(),original=fs.readFileSync(f.file,"utf8");try{
   for(const data of [{is_free_tier:true,usage_daily:0},{is_free_tier:false,free_model_daily_requests:{used:0,limit:50,remaining:50}},{is_free_tier:true,free_model_daily_requests:{used:2,limit:50,remaining:50}}]){
    vi.stubGlobal("fetch",vi.fn().mockResolvedValue(new Response(JSON.stringify({data}))));await expect(refreshOpenRouterUsage(f.root,f.env)).rejects.toThrow("request counts");expect(fs.readFileSync(f.file,"utf8")).toBe(original);
   }
  }finally{fs.rmSync(f.root,{recursive:true,force:true});}
 });
 it("keeps a same-day prior baseline when a lower provider count is observed",async()=>{
  const f=fixture();try{
   const env={...f.env,OPENROUTER_USAGE_DATE:new Date().toISOString().slice(0,10),OPENROUTER_REQUESTS_USED_TODAY:'7'};
   vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response(JSON.stringify({data:{is_free_tier:true,free_model_daily_requests:{used:3,limit:50,remaining:47}}}))));
   await refreshOpenRouterUsage(f.root,env);
   expect(env.OPENROUTER_REQUESTS_USED_TODAY).toBe('7');
  }finally{fs.rmSync(f.root,{recursive:true,force:true});}
 });
 it("blocks mid-campaign refresh before even requesting metadata and preserves receipts",async()=>{
  const f=fixture(),governor=new OpenRouterGovernor(f.env.KLYRO_PROVIDER_QUOTA_DB);try{
   const day=new Date().toISOString().slice(0,10),config={day,prior:0,daily:40,rpm:6};governor.reserve(config,"generated-control");
   const request=vi.fn();vi.stubGlobal("fetch",request);await expect(refreshOpenRouterUsage(f.root,f.env)).rejects.toThrow("receipts");expect(request).not.toHaveBeenCalled();expect(governor.snapshot(config).requests).toBe(1);
  }finally{governor.close();fs.rmSync(f.root,{recursive:true,force:true});}
 });
});
