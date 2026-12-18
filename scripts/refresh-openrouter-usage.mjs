// Read-only provider metadata; updates only the local daily request baseline, never caps.
import fs from "node:fs";
import path from "node:path";
import {DatabaseSync} from "node:sqlite";
import "../server/load-environment.ts";
import {endpointRequestHeaders} from "../server/endpoint-auth.ts";
const requestedDay=new Date().toISOString().slice(0,10);
const ledger=process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite");
if(fs.existsSync(ledger)){
 const db=new DatabaseSync(ledger,{readOnly:true});
 try{
  if(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='or_receipts'").get()){
   const local=db.prepare("SELECT COUNT(*) AS n FROM or_receipts WHERE day=?").get(requestedDay);
   if(local.n>0)throw new Error("Today's local campaign already has request receipts. Baseline unchanged to avoid counting these requests twice; preserve the existing ledger and baseline.");
  }
 }finally{db.close();}
}
const response=await fetch("https://openrouter.ai/api/v1/key",{headers:endpointRequestHeaders("https://openrouter.ai/api/v1/key"),redirect:"error",signal:AbortSignal.timeout(15000)});
if(!response.ok)throw new Error(`OpenRouter usage metadata HTTP ${response.status}; baseline unchanged.`);
const text=await response.text();if(Buffer.byteLength(text)>65536)throw new Error("Usage metadata exceeds its 64 KiB bound; baseline unchanged.");
const body=JSON.parse(text),usage=body.data?.free_model_daily_requests;
if(body.data?.is_free_tier!==true||!usage||![usage.used,usage.limit,usage.remaining].every(value=>Number.isSafeInteger(value)&&value>=0)||usage.limit<1||usage.remaining>usage.limit||usage.used+usage.remaining<usage.limit)throw new Error("Provider did not supply valid free-tier request counts; baseline unchanged. Dollar usage is not a request count.");
if(new Date().toISOString().slice(0,10)!==requestedDay)throw new Error("UTC date changed during metadata read; repeat the read before updating the baseline.");
const updates={OPENROUTER_USAGE_DATE:requestedDay,OPENROUTER_REQUESTS_USED_TODAY:String(usage.used)};
let source=fs.readFileSync(".env","utf8");
for(const [name,value]of Object.entries(updates)){
 const pattern=new RegExp(`^${name}=.*$`,"gm");
 source=pattern.test(source)?source.replace(pattern,`${name}=${value}`):source.trimEnd()+`\n${name}=${value}\n`;
}
fs.writeFileSync(".env",source);
console.log(JSON.stringify({status:"REFRESHED_FROM_REAL_PROVIDER_REQUEST_COUNTS",date:updates.OPENROUTER_USAGE_DATE,used:usage.used,limit:usage.limit,remaining:usage.remaining,caps_changed:false,inference_sent:false}));
