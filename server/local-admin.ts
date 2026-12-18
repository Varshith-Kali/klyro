import type express from "express";

/** Explicit workstation opt-in. Never trust forwarding headers or nonlocal origins. */
export function localAdminPrincipal(req:express.Request,env:NodeJS.ProcessEnv=process.env){
  if(env.KLYRO_LOCAL_ADMIN!=="1"||!["127.0.0.1","::1","localhost"].includes(env.HOST?.trim()||"127.0.0.1"))return null;
  const local=(address:string|undefined)=>Boolean(address&&["127.0.0.1","::1","::ffff:127.0.0.1"].includes(address));
  if(!local(req.socket.remoteAddress)||!local(req.socket.localAddress))return null;
  if(Object.keys(req.headers).some(key=>key==="forwarded"||key.startsWith("x-forwarded-")))return null;
  if(req.headers["sec-fetch-site"]==="cross-site")return null;
  try{
    const host=new URL(`http://${req.headers.host||""}`);
    if(!["localhost","127.0.0.1","[::1]"].includes(host.hostname)||host.username||host.password||host.pathname!=="/")return null;
    if(req.headers.origin&&new URL(req.headers.origin).host!==host.host)return null;
  }catch{return null;}
  return {username:"local-test-admin",role:"admin" as const,tenant_id:"default",scopes:["*" as const],auth_method:"local_admin" as const};
}
