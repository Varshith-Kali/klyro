import {describe,it,expect} from "vitest";
import express from "express";
import {createApiRateLimit} from "../../server/api-rate-limit.ts";

describe("public API quota middleware",()=>{
  it("does not evict live client buckets when the bounded admission table fills",async()=>{
    let now=1000;
    const app=express();
    // Test-only proxy trust provides distinct client identities on loopback.
    app.set("trust proxy",true);
    app.use(createApiRateLimit({limit:1,windowMs:60_000,maxClients:1,now:()=>now}));
    app.get("/",(_req,res)=>res.end("ok"));
    const server=app.listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>server.once("listening",resolve));
    try{
      const url=`http://127.0.0.1:${(server.address() as {port:number}).port}/`;
      const get=(ip:string)=>fetch(url,{headers:{"X-Forwarded-For":ip}});
      expect((await get("192.0.2.1")).status).toBe(200);
      expect((await get("192.0.2.2")).status).toBe(429);
      expect((await get("192.0.2.1")).status).toBe(429);
      now+=60_000;
      expect((await get("192.0.2.2")).status).toBe(200);
    }finally{await new Promise<void>((resolve,reject)=>server.close(error=>error?reject(error):resolve()));}
  });
  it("returns a usable Retry-After and restores admission at the window boundary",async()=>{
    let now=1000;
    const app=express();
    app.use(createApiRateLimit({limit:2,windowMs:60_000,now:()=>now}));
    app.get("/",(_req,res)=>res.json({ok:true}));
    const server=app.listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>server.once("listening",resolve));
    try{
      const url=`http://127.0.0.1:${(server.address() as {port:number}).port}/`;
      expect((await fetch(url)).status).toBe(200);
      expect((await fetch(url)).status).toBe(200);
      now+=20_000;
      const blocked=await fetch(url);
      expect(blocked.status).toBe(429);
      expect(blocked.headers.get("retry-after")).toBe("40");
      expect(await blocked.json()).toMatchObject({retry_after_ms:40000});
      now+=40_000;
      expect((await fetch(url)).status).toBe(200);
    }finally{await new Promise<void>((resolve,reject)=>server.close(error=>error?reject(error):resolve()));}
  });
});
