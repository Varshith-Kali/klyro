import type express from "express";

/** Physical loopback and matching HTTP host, without proxy forwarding. */
export function isDirectLoopbackRequest(req:express.Request,env:NodeJS.ProcessEnv=process.env){
  if(!["127.0.0.1","::1","localhost"].includes(env.HOST?.trim()||"127.0.0.1"))return false;
  const local=(address:string|undefined)=>Boolean(address&&["127.0.0.1","::1","::ffff:127.0.0.1"].includes(address));
  if(!local(req.socket.remoteAddress)||!local(req.socket.localAddress))return false;
  if(Object.keys(req.headers).some(key=>key==="forwarded"||key.startsWith("x-forwarded-")))return false;
  if(req.headers["sec-fetch-site"]==="cross-site")return false;
  try{
    const host=new URL(`http://${req.headers.host||""}`);
    if(!["localhost","127.0.0.1","[::1]"].includes(host.hostname)||host.username||host.password||host.pathname!=="/"||host.search||host.hash)return false;
    if(req.headers.origin&&new URL(req.headers.origin).host!==host.host)return false;
  }catch{return false;}
  return true;
}

/** Explicit workstation opt-in. Never trust forwarding headers or nonlocal origins. */
export function localAdminPrincipal(req:express.Request,env:NodeJS.ProcessEnv=process.env){
  if(env.KLYRO_LOCAL_ADMIN!=="1"||!isDirectLoopbackRequest(req,env))return null;
  return {username:"local-test-admin",role:"admin" as const,tenant_id:"default",scopes:["*" as const],auth_method:"local_admin" as const};
}
