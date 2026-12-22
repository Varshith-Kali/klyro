import fs from "node:fs";
import http from "node:http";
import type {AddressInfo} from "node:net";
import {describe,it,expect,vi} from "vitest";
import {createWardenApp} from "../../server/app.ts";
import {isPublicApiRequest} from "../../server/api-access.ts";
import {createScopedApiKey} from "../../server/security.ts";

describe("default-deny API authentication against actual declared route inventory",()=>{
 it("protects every nonpublic route before handlers/body parsing, including future paths and aliases",async()=>{
  vi.stubEnv("KLYRO_LOCAL_ADMIN","0");
  const created=createWardenApp({rootDir:process.cwd(),dbPath:":memory:"}),server=http.createServer(created.app);
  try{
   await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));const base=`http://127.0.0.1:${(server.address() as AddressInfo).port}`;
   const source=fs.readFileSync("server/app.ts","utf8");
   const inventory=[...source.matchAll(/app\.(get|post|put|patch|delete)\(\s*"([^"]+)"/g)].map(match=>({method:match[1].toUpperCase(),path:match[2]}));
   expect(inventory.length).toBeGreaterThanOrEqual(103);
   for(const route of inventory){
    if(!route.path.startsWith("/api/")||isPublicApiRequest(route.method,route.path.slice(4)))continue;
    const url=base+route.path.replace(/:[a-zA-Z_]+/g,"access-probe-does-not-exist");
    const response=await fetch(url,{method:route.method,...(route.method!=="GET"?{headers:{"Content-Type":"application/json"},body:"{}"}:{})});
    expect(response.status,`${route.method} ${route.path}`).toBe(401);expect(await response.json()).toHaveProperty("error");
   }
   for(const route of ["/api/Scans","/api/scans/","/api/crucible/v2/runs","/api/future-private-route","/metrics"])expect((await fetch(base+route)).status,route).toBe(401);
   expect((await fetch(base+"/api/scans",{method:"POST",headers:{"Content-Type":"application/json"},body:"invalid JSON"})).status).toBe(401);
   expect((await fetch(base+"/health")).status).toBe(200);
   const ready=await(await fetch(base+"/ready")).json();expect(ready.ready).toBe(true);expect(ready).not.toHaveProperty("disk");expect(ready).not.toHaveProperty("queue_depth");
   const status=await(await fetch(base+"/api/auth/status")).json();expect(status.principal.auth_method).toBe("anonymous");expect(status.redteam_allowlist).toEqual([]);
   const viewer=createScopedApiKey(created.db,{tenant_id:"auth-inventory",name:"viewer",role:"viewer",scopes:["read:scans"],created_by:"test"}).api_key_plaintext;
   const headers={"x-api-key":viewer};
   expect((await fetch(base+"/api/scans",{headers})).status).toBe(200);
   const writeOnly=createScopedApiKey(created.db,{tenant_id:"auth-inventory",name:"write-only",role:"analyst",scopes:["write:scans"],created_by:"test"}).api_key_plaintext;
   for(const route of ["/api/scans","/api/scans/nonexistent","/api/scans/nonexistent/report","/api/scans/nonexistent/bundle","/api/sbom/nonexistent","/api/evidence/findings"]){
    expect((await fetch(base+route,{headers:{"x-api-key":writeOnly}})).status,route).toBe(403);
   }
   expect((await fetch(base+"/api/scans/nonexistent/report",{headers})).status).toBe(404);
   expect((await fetch(base+"/api/keys",{headers})).status).toBe(403);
   expect((await fetch(base+"/api/scans",{method:"POST",headers:{...headers,"Content-Type":"application/json"},body:"{}"})).status).toBe(403);
  }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));await created.close();vi.unstubAllEnvs();}
 },30000);
});
