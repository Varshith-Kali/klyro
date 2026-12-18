import {describe,it,expect} from "vitest";
import type express from "express";
import {localAdminPrincipal} from "../../server/local-admin.ts";
import {createWardenApp} from "../../server/app.ts";
import http from "node:http";
import type {AddressInfo} from "node:net";
const request=(headers:Record<string,string|undefined>={},remoteAddress="127.0.0.1",localAddress="127.0.0.1")=>({headers:{host:"localhost:3000",...headers},socket:{remoteAddress,localAddress}} as express.Request);
describe("explicit localhost administrator testing mode",()=>{
 it("requires opt-in and a loopback listener and peer",()=>{
  expect(localAdminPrincipal(request(),{})).toBeNull();
  expect(localAdminPrincipal(request(),{KLYRO_LOCAL_ADMIN:"1"})?.role).toBe("admin");
  expect(localAdminPrincipal(request(),{KLYRO_LOCAL_ADMIN:"1",HOST:"0.0.0.0"})).toBeNull();
  expect(localAdminPrincipal(request({},"192.168.1.10"),{KLYRO_LOCAL_ADMIN:"1"})).toBeNull();
  expect(localAdminPrincipal(request({},"127.0.0.1","0.0.0.0"),{KLYRO_LOCAL_ADMIN:"1"})).toBeNull();
 });
 it("rejects DNS rebinding, cross-origin and forwarded requests",()=>{
  for(const headers of [{host:"attacker.invalid"},{origin:"https://attacker.invalid"},{"sec-fetch-site":"cross-site"},{"x-forwarded-for":"127.0.0.1"},{forwarded:"for=127.0.0.1"}])expect(localAdminPrincipal(request(headers),{KLYRO_LOCAL_ADMIN:"1"})).toBeNull();
  expect(localAdminPrincipal(request({origin:"http://localhost:3000"}),{KLYRO_LOCAL_ADMIN:"1"})?.auth_method).toBe("local_admin");
 });
 it("grants actual admin API access only locally and reports the correct onboarding state",async()=>{
  const previous=process.env.KLYRO_LOCAL_ADMIN,host=process.env.HOST;
  process.env.KLYRO_LOCAL_ADMIN="1";process.env.HOST="127.0.0.1";
  const created=createWardenApp({rootDir:process.cwd(),dbPath:":memory:"}),server=http.createServer(created.app);
  try{
   await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));const base=`http://127.0.0.1:${(server.address() as AddressInfo).port}`;
   expect((await fetch(base+"/api/keys")).status).toBe(200);
   const onboarding=await(await fetch(base+"/api/onboarding")).json();expect(onboarding.steps.find((step:{id:string})=>step.id==="claim_admin").completed).toBe(true);
   // Node fetch normalizes Host; use raw HTTP so the rebinding control reaches the server.
   for(const headers of [{Origin:"https://attacker.invalid"},{Host:"attacker.invalid"},{"x-forwarded-for":"127.0.0.1"},{"x-api-key":"invalid-control-key"}]){
    const status=await new Promise<number>((resolve,reject)=>{const request=http.get(base+"/api/keys",{headers},response=>{response.resume();response.once("end",()=>resolve(response.statusCode||0));});request.on("error",reject);request.setTimeout(2000,()=>request.destroy(new Error("Control timed out")));});
    expect(status,JSON.stringify(headers)).not.toBe(200);
   }
  }finally{
   server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));await created.close();
   if(previous===undefined)delete process.env.KLYRO_LOCAL_ADMIN;else process.env.KLYRO_LOCAL_ADMIN=previous;
   if(host===undefined)delete process.env.HOST;else process.env.HOST=host;
  }
 },30000);
});
