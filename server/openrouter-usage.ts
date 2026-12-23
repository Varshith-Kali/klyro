import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {DatabaseSync} from "node:sqlite";
import {endpointRequestHeaders} from "./endpoint-auth.ts";

export async function readOpenRouterUsage(env:NodeJS.ProcessEnv=process.env){
  const day=new Date().toISOString().slice(0,10);
  if(!env.OPENROUTER_API_KEY?.trim())throw new Error("Configure OPENROUTER_API_KEY privately before refreshing usage.");
  const endpoint="https://openrouter.ai/api/v1/key";
  const response=await fetch(endpoint,{headers:endpointRequestHeaders(endpoint,env),redirect:"error",signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new Error(`OpenRouter usage metadata HTTP ${response.status}; baseline unchanged.`);
  if(!response.body)throw new Error("Provider returned no usage metadata; baseline unchanged.");
  const chunks:Uint8Array[]=[];let length=0;
  for await(const chunk of response.body){length+=chunk.byteLength;if(length>65536)throw new Error("Usage metadata exceeds its 64 KiB bound; baseline unchanged.");chunks.push(chunk);}
  const body=JSON.parse(Buffer.concat(chunks).toString("utf8")) as {data?:{is_free_tier?:boolean;free_model_daily_requests?:{used:number;limit:number;remaining:number}}};
  const usage=body.data?.free_model_daily_requests;
  if(body.data?.is_free_tier!==true||!usage||![usage.used,usage.limit,usage.remaining].every(value=>Number.isSafeInteger(value)&&value>=0)||usage.limit<1||usage.remaining!==Math.max(0,usage.limit-usage.used))throw new Error("Provider did not supply consistent free-tier request counts; dollar usage is not a request count. Baseline unchanged.");
  if(new Date().toISOString().slice(0,10)!==day)throw new Error("UTC date changed during refresh; repeat the metadata read.");
  return {date:day,...usage};
}

/** Refresh actual request counts before a campaign. Never resets receipts or raises caps. */
export async function refreshOpenRouterUsage(rootDir:string,env:NodeJS.ProcessEnv=process.env){
  const day=new Date().toISOString().slice(0,10);
  const ledger=env.KLYRO_PROVIDER_QUOTA_DB||path.join(rootDir,"data/provider-quota.sqlite");
  const assertNoReceipts=()=>{
    if(!fs.existsSync(ledger))return;
    const db=new DatabaseSync(ledger,{readOnly:true});
    try{
      if(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='or_receipts'").get()){
        const row=db.prepare("SELECT COUNT(*) AS n FROM or_receipts WHERE day=?").get(day) as {n:number};
        if(row.n>0)throw new Error("Today's campaign already has request receipts. Preserve its baseline and ledger to avoid counting requests twice.");
      }
    }finally{db.close();}
  };
  assertNoReceipts();
  const usage=await readOpenRouterUsage(env);
  if(usage.date!==day||new Date().toISOString().slice(0,10)!==day)throw new Error("UTC date changed during refresh; repeat the metadata read.");
  assertNoReceipts();
  const file=path.join(rootDir,".env");
  let source=fs.readFileSync(file,"utf8");
  const previous=env.OPENROUTER_USAGE_DATE===day?Number(env.OPENROUTER_REQUESTS_USED_TODAY):0;
  const baseline=Math.max(usage.used,Number.isSafeInteger(previous)&&previous>=0?previous:0);
  const updates={OPENROUTER_USAGE_DATE:day,OPENROUTER_REQUESTS_USED_TODAY:String(baseline)};
  for(const [name,value]of Object.entries(updates)){
    const pattern=new RegExp(`^${name}=.*$`,"gm");
    source=pattern.test(source)?source.replace(pattern,`${name}=${value}`):source.trimEnd()+`\n${name}=${value}\n`;
  }
  const temporary=path.join(rootDir,`.env.usage-${crypto.randomUUID()}.tmp`);
  try{fs.writeFileSync(temporary,source,{flag:"wx",mode:fs.statSync(file).mode});fs.renameSync(temporary,file);}
  finally{if(fs.existsSync(temporary))fs.unlinkSync(temporary);}
  Object.assign(env,updates);
  return {status:"REFRESHED_FROM_REAL_PROVIDER_REQUEST_COUNTS",date:day,used:usage.used,limit:usage.limit,remaining:usage.remaining,caps_changed:false,inference_sent:false};
}
