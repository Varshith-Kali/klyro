import {afterEach,describe,it,expect,vi} from "vitest";
import {queryOsvBatch,MemoryOsvCacheStore} from "../../server/osv-client.ts";
import {summarizeAdvisoryCoverage} from "../../server/advisory-coverage.ts";
import {exportCycloneDx16} from "../../server/cyclonedx-export.ts";
import {buildCycloneDxSbom,fingerprintBuffer} from "../../server/scanner.ts";
const pkg={ecosystem:"npm" as const,name:"coverage-control",version:"1.0.0"};
afterEach(()=>vi.unstubAllGlobals());

describe("OSV response/coverage contract controls (not model detection accuracy)",()=>{
 it("rejects missing, short, null and malformed batch results rather than caching a clean response",async()=>{
  for(const body of [{},{results:[]},{results:[null]},{results:[{vulns:{}}]},{results:[{vulns:[{}]}]}]){
   const store=new MemoryOsvCacheStore();vi.stubGlobal("fetch",vi.fn(async()=>Response.json(body)));
   const result=await queryOsvBatch([pkg],{store});expect(result.freshness).toBe("not_queried");expect(result.results[0].error).toBeTruthy();expect(await store.get("npm:coverage-control@1.0.0")).toBeNull();
  }
 });
 it("follows ordered querybatch pages, deduplicates ids and excludes withdrawn advisories",async()=>{
  const pages:string[]=[];
  vi.stubGlobal("fetch",vi.fn(async(url:string,init:RequestInit)=>{
   if(url.endsWith("querybatch")){
    const query=JSON.parse(String(init.body)).queries[0];pages.push(query.page_token||"first");expect(query.package.name).toBe(pkg.name);expect(query.version).toBe(pkg.version);
    return Response.json({results:[query.page_token?{vulns:[{id:"CONTROL-1"},{id:"CONTROL-WITHDRAWN"}]}:{vulns:[{id:"CONTROL-1"}],next_page_token:"page-two"}]});
   }
   const id=url.split("/").at(-1);return Response.json({id,...(id==="CONTROL-WITHDRAWN"?{withdrawn:new Date().toISOString()}:{}),affected:[{package:{ecosystem:"npm",name:pkg.name},versions:[pkg.version]}]});
  }));
  const result=await queryOsvBatch([pkg]);expect(pages).toEqual(["first","page-two"]);expect(result.freshness).toBe("live_cached");expect(result.results[0].advisories.map(item=>item.id)).toEqual(["CONTROL-1"]);
 });
 it("keeps incomplete detail/pagination evidence partial, including subsequent cache reads",async()=>{
  const store=new MemoryOsvCacheStore();
  vi.stubGlobal("fetch",vi.fn(async(url:string)=>Response.json(url.endsWith("querybatch")?{results:[{vulns:[{id:"CONTROL-UNVERIFIED"}],next_page_token:"repeated"}]}:{id:"wrong-id",affected:[]})));
  const first=await queryOsvBatch([pkg],{store});expect(first.freshness).toBe("partial");expect(first.results[0].advisories[0]).toMatchObject({severity:"info",summary:expect.stringContaining("Unverified")});
  vi.stubGlobal("fetch",vi.fn(()=>{throw new Error("Fresh cache should not query network");}));
  const cached=await queryOsvBatch([pkg],{store});expect(cached.freshness).toBe("partial");expect(cached.cache_hits).toBe(1);
 });
 it("does not describe a mixed fresh-cache/missing-package batch as fully checked",async()=>{
  const store=new MemoryOsvCacheStore();await store.set("npm:coverage-control@1.0.0","npm",pkg.name,pkg.version,JSON.stringify({...pkg,freshness:"no_vulnerabilities_found",advisories:[]}),3600);
  const result=await queryOsvBatch([pkg,{...pkg,name:"missing-control"}],{store,allowNetwork:false});expect(result.freshness).toBe("partial");
  const coverage=summarizeAdvisoryCoverage(3,1,result);expect(coverage).toMatchObject({status:"partial",declared_packages:3,queried_packages:2,completed_packages:1,incomplete_packages:1,unresolved_constraints:1});
  const bom=buildCycloneDxSbom(fingerprintBuffer("control.txt",Buffer.from("layout control")),["control"]);bom.osv_cache_status=coverage;
  const property=exportCycloneDx16(bom).properties.find(item=>item.name==="klyro:osv_cache_status");expect(JSON.parse(property!.value)).toMatchObject({completed_packages:1,unresolved_constraints:1});
 });
 it("reports all-unresolved declarations without claiming an advisory check",()=>{
  expect(summarizeAdvisoryCoverage(2,2,null)).toMatchObject({status:"not_configured",queried_packages:0,declared_packages:2,unresolved_constraints:2});
  expect(summarizeAdvisoryCoverage(0,0,null,["unsupported manifest"])).toMatchObject({status:"partial",warnings:["unsupported manifest"],queried_packages:0});
 });
});
