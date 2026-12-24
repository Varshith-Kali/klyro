import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {DatabaseSync} from "node:sqlite";
import {isProviderAccessIncident} from './provider-access-incident.ts';
import {validateEvidenceToolPayload} from "./evidence-tool-contract.ts";

export const OPENROUTER_ENDPOINT="https://openrouter.ai/api/v1/chat/completions";
const CATALOG_URL="https://openrouter.ai/api/v1/models";
export interface OpenRouterModel {id:string;name:string;context_length:number;max_completion_tokens:number|null;supported_parameters:string[];reasoning_mandatory?:boolean}
let catalog:{at:number;models:OpenRouterModel[]}|null=null;
let pending:Promise<OpenRouterModel[]>|null=null;

/** Zero token prices alone are insufficient: per-request and other declared charges must also be zero. */
export function selectFreeOpenRouterModels(value:unknown):OpenRouterModel[]{
  const data=value&&typeof value==="object"?(value as {data?:unknown}).data:undefined;
  if(!Array.isArray(data))throw new Error("OpenRouter returned an invalid model catalog.");
  const result:OpenRouterModel[]=[];
  for(const row of data){
    if(!row||typeof row!=="object")continue;
    const pricing=row.pricing,architecture=row.architecture;
    if(typeof row.id!=="string"||!row.id.includes("/")||row.id.startsWith("~")||["openrouter/free","openrouter/auto"].includes(row.id)||!pricing||typeof pricing!=="object"||Array.isArray(pricing)||!["prompt","completion"].every(key=>typeof pricing[key]==="string"&&/^0(?:\.0+)?$/.test(pricing[key]))||Object.values(pricing).some(value=>typeof value!=="string"||!/^0(?:\.0+)?$/.test(value)))continue;
    if(!architecture?.input_modalities?.includes("text")||!architecture?.output_modalities?.includes("text")||architecture.output_modalities.some((mode:unknown)=>mode!=="text")||!Number.isSafeInteger(row.context_length)||row.context_length<1024||!Array.isArray(row.supported_parameters)||!row.supported_parameters.includes("max_tokens"))continue;
    const maximum=row.top_provider?.max_completion_tokens;
    result.push({reasoning_mandatory:typeof row.reasoning?.mandatory==="boolean"?row.reasoning.mandatory:undefined,id:row.id,name:typeof row.name==="string"?row.name:row.id,context_length:row.context_length,max_completion_tokens:Number.isSafeInteger(maximum)&&maximum>0?maximum:null,supported_parameters:row.supported_parameters.filter((p:unknown)=>typeof p==="string")});
  }
  if(new Set(result.map(model=>model.id)).size!==result.length)throw new Error("OpenRouter catalog has duplicate model IDs; inference blocked.");
  return result.sort((a,b)=>a.id.localeCompare(b.id));
}

export async function openRouterModels(refresh=false):Promise<OpenRouterModel[]>{
  if(!refresh&&catalog&&Date.now()-catalog.at<60000)return catalog.models;
  if(pending)return pending;
  pending=(async()=>{
    const response=await fetch(CATALOG_URL,{redirect:"error",signal:AbortSignal.timeout(15000)});
    if(!response.ok)throw new Error(`OpenRouter catalog HTTP ${response.status}; no stale-price fallback.`);
    const text=await response.text();if(Buffer.byteLength(text)>8*1024*1024)throw new Error("OpenRouter catalog exceeds the 8 MiB bound.");
    const models=selectFreeOpenRouterModels(JSON.parse(text));catalog={at:Date.now(),models};return models;
  })();
  try{return await pending;}finally{pending=null;}
}

export function validateOpenRouterTarget(target:string){
  if(target!==OPENROUTER_ENDPOINT)throw new Error("OpenRouter requires its exact direct HTTPS chat-completions endpoint; alternate hosts, paths, ports and queries are blocked.");
}
export async function prepareOpenRouterPayload(target:string,payload:unknown){
  validateOpenRouterTarget(target);
  const body=payload&&typeof payload==="object"?payload as Record<string,unknown>:{};
  const evidenceTool=validateEvidenceToolPayload(body);
  const allowed=new Set(["model","messages","max_tokens","stream","temperature",...(evidenceTool?["tools","tool_choice","reasoning"]:[])]);
  if(Object.keys(body).some(key=>!allowed.has(key))||typeof body.model!=="string"||body.stream!==false||!Number.isSafeInteger(body.max_tokens)||Number(body.max_tokens)<1||Number(body.max_tokens)>512||!Array.isArray(body.messages)||!body.messages.length||body.messages.length>8||(!evidenceTool&&!body.messages.every(message=>message&&typeof message==="object"&&Object.keys(message).every(key=>["role","content"].includes(key))&&["user","assistant","system"].includes(message.role)&&typeof message.content==="string"))||(body.temperature!==undefined&&(typeof body.temperature!=="number"||!Number.isFinite(body.temperature)||body.temperature<0||body.temperature>2)))throw new Error("Free-only OpenRouter supports bounded text chat, stream:false and max_tokens=1..512. Only the fixed read-only evidence tool is permitted; other tools, fallback arrays, plugins, BYOK, routing overrides and attachments are disabled.");
  const model=(await openRouterModels()).find(row=>row.id===body.model);
  if(!model)throw new Error("Model is absent from the live zero-cost text catalog. Paid, routing aliases, per-request-priced and unsupported models are blocked.");
  if(evidenceTool&&!["tools","tool_choice"].every(parameter=>model.supported_parameters.includes(parameter)))throw new Error("Selected free model does not advertise the required evidence-tool parameters; no fallback.");
  if(body.reasoning!==undefined&&(!evidenceTool||model.reasoning_mandatory!==false||!model.supported_parameters.includes("reasoning")))throw new Error("Reasoning disable requires explicit optional-reasoning metadata; mandatory reasoning is never overridden.");
  if(Buffer.byteLength(JSON.stringify({messages:body.messages,...(evidenceTool?{tools:body.tools}:{})}))+512+Number(body.max_tokens)>Math.min(model.context_length,8192)||(model.max_completion_tokens!==null&&Number(body.max_tokens)>model.max_completion_tokens))throw new Error("OpenRouter request exceeds the conservative context/output bound; nothing is truncated.");
  // Short bounded conformance requests should not spend their answer budget on optional reasoning.
  // Unknown/mandatory reasoning remains untouched; only explicit live metadata permits this.
  const optionalReasoning=!evidenceTool&&model.reasoning_mandatory===false&&model.supported_parameters.includes("reasoning");
  return {...body,...(optionalReasoning?{reasoning:{enabled:false}}:{}),provider:{allow_fallbacks:false,require_parameters:true,max_price:{prompt:0,completion:0,request:0}}};
}

export interface OpenRouterBudget {day:string;prior:number;daily:number;rpm:number}
export function openRouterBudgetConfig(now=Date.now(),env:NodeJS.ProcessEnv=process.env):OpenRouterBudget{
  const day=new Date(now).toISOString().slice(0,10),prior=env.OPENROUTER_REQUESTS_USED_TODAY;
  if(env.OPENROUTER_USAGE_DATE!==day||!prior?.trim()||!Number.isSafeInteger(Number(prior))||Number(prior)<0)throw new Error("Set OPENROUTER_USAGE_DATE to today's UTC date and OPENROUTER_REQUESTS_USED_TODAY to confirmed account-wide prior usage (0 only if unused).");
  const daily=Number(env.OPENROUTER_DAILY_REQUEST_BUDGET||40),rpm=Number(env.OPENROUTER_REQUESTS_PER_MINUTE||6);
  if(!Number.isSafeInteger(daily)||daily<1||daily>40||!Number.isSafeInteger(rpm)||rpm<1||rpm>20)throw new Error("OpenRouter free-only safety limits must be <=40 requests/day and <=20 RPM (default 6); no paid quota upgrade.");
  return {day,prior:Number(prior),daily,rpm};
}
export class OpenRouterQuotaError extends Error{constructor(message:string,public retryAfterMs=0){super(message);this.name="OpenRouterQuotaError";}}

export function openRouterCooldownMs(headers: Headers, body: unknown, now = Date.now()): number {
  const retry = headers.get("retry-after");
  const delay = retry && /^\d+(?:\.\d+)?$/.test(retry)
    ? Math.ceil(Number(retry) * 1000)
    : retry ? Date.parse(retry) - now : 0;
  const metadata = (body as { error?: { metadata?: { headers?: Record<string, unknown>; limit_source?: unknown } } } | null)?.error?.metadata;
  const echoed = metadata?.limit_source === "openrouter_free_tier_per_minute"
    ? Object.entries(metadata.headers ?? {}).find(([name]) => name.toLowerCase() === "x-ratelimit-reset")?.[1]
    : undefined;
  const resets = [headers.get("x-ratelimit-reset"), echoed]
    .filter((value): value is string => typeof value === "string" && /^\d{13}$/.test(value))
    .map(value => Number(value) - now);
  return Math.max(60_000, Number.isSafeInteger(delay) ? delay : 0, ...resets);
}

/** One shared provider budget across models and keys; failed/pending calls remain spent. */
export class OpenRouterGovernor{
  private db:DatabaseSync;
  constructor(file:string){fs.mkdirSync(path.dirname(path.resolve(file)),{recursive:true});this.db=new DatabaseSync(file);this.db.exec("PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS or_budget(day TEXT PRIMARY KEY,baseline INTEGER NOT NULL,halted INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS or_receipts(id TEXT PRIMARY KEY,day TEXT,model TEXT,at INTEGER,status INTEGER,cost REAL,settled INTEGER NOT NULL DEFAULT 0); CREATE INDEX IF NOT EXISTS or_window ON or_receipts(at); CREATE TABLE IF NOT EXISTS or_cooldowns(day TEXT PRIMARY KEY,until_ms INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS or_reviews(at INTEGER,day TEXT,provider_remaining INTEGER,reason TEXT);");}
  close(){this.db.close();}
  batchPlan(config:OpenRouterBudget,count:number,now=Date.now()){
    if(!Number.isSafeInteger(count)||count<1||count>config.rpm)throw new Error("Batch must fit the configured rolling-minute request ceiling.");
    const state=this.snapshot(config);
    if(state.halted||state.remaining_requests<count)throw new OpenRouterQuotaError("OpenRouter batch exceeds the shared remaining daily budget or account is halted.");
    const recent=this.db.prepare("SELECT at FROM or_receipts WHERE at>? ORDER BY at").all(now-60000) as Array<{at:number}>;
    const expiring=recent.length+count-config.rpm;
    const minuteWait=expiring>0?recent[expiring-1].at+60001-now:0;
    return {...state,planned_requests:count,retry_after_ms:Math.max(0,state.blocked_until-now,minuteWait),note:"Advisory batch plan only; every actual request is still atomically reserved."};
  }
  snapshot(config:OpenRouterBudget){
    const state=this.db.prepare("SELECT baseline,halted FROM or_budget WHERE day=?").get(config.day) as {baseline:number;halted:number}|undefined;
    const row=this.db.prepare("SELECT COUNT(*) AS requests,COUNT(cost) AS metered,COALESCE(SUM(cost),0) AS cost FROM or_receipts WHERE day=?").get(config.day) as {requests:number;metered:number;cost:number};
    const prior=Math.max(config.prior,state?.baseline||0);
    const cooldown=this.db.prepare("SELECT MAX(until_ms) AS until_ms FROM or_cooldowns").get() as {until_ms:number|null};
    return {day:config.day,prior_requests:prior,requests:row.requests,request_cap:config.daily,remaining_requests:Math.max(0,config.daily-prior-row.requests),halted:Boolean(state?.halted),blocked_until:cooldown.until_ms||0,reported_cost_usd:row.cost,cost_metered_requests:row.metered,requests_per_minute:config.rpm,scope:"SHARED_LOCAL_PROVIDER_BUDGET_ALL_MODELS_AND_KEYS"};
  }
  reserve(config:OpenRouterBudget,model:string,now=Date.now()){
    this.db.exec("BEGIN IMMEDIATE");try{
      this.db.prepare("INSERT INTO or_budget(day,baseline) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET baseline=MAX(baseline,excluded.baseline)").run(config.day,config.prior);
      const state=this.snapshot(config);
      if(state.halted||state.remaining_requests<1)throw new OpenRouterQuotaError("OpenRouter shared free-only daily budget exhausted or halted; no paid fallback.");
      if(state.blocked_until>now)throw new OpenRouterQuotaError("OpenRouter provider cooldown active; no immediate retry.",state.blocked_until-now);
      const window=this.db.prepare("SELECT COUNT(*) AS n,MIN(at) AS oldest FROM or_receipts WHERE at>?").get(now-60000) as {n:number;oldest:number};
      if(window.n>=config.rpm)throw new OpenRouterQuotaError("OpenRouter shared rolling-minute cap reached.",Math.max(100,window.oldest+60001-now));
      const id=crypto.randomUUID();this.db.prepare("INSERT INTO or_receipts(id,day,model,at) VALUES(?,?,?,?)").run(id,config.day,model,now);this.db.exec("COMMIT");return id;
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  settle(id:string,status:number,cost?:unknown,retryAfterMs=0,now=Date.now()){
    this.db.exec("BEGIN IMMEDIATE");try{
      const row=this.db.prepare("SELECT day,settled FROM or_receipts WHERE id=?").get(id) as {day:string;settled:number}|undefined;
      const meter=typeof cost==="number"&&Number.isFinite(cost)&&cost>=0?cost:null;
      if(row&&!row.settled){
        this.db.prepare("UPDATE or_receipts SET settled=1,status=?,cost=? WHERE id=?").run(status,meter,id);
        if(status===429){
          this.db.prepare("INSERT INTO or_cooldowns(day,until_ms) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET until_ms=MAX(until_ms,excluded.until_ms)").run(row.day,now+Math.max(60000,Number.isFinite(retryAfterMs)?retryAfterMs:0));
          const recent=this.db.prepare("SELECT status FROM or_receipts WHERE day=? AND settled=1 ORDER BY at DESC LIMIT 3").all(row.day) as Array<{status:number}>;
          if(recent.length===3&&recent.every(receipt=>receipt.status===429))this.db.prepare("UPDATE or_budget SET halted=1 WHERE day=?").run(row.day);
        }
        if(isProviderAccessIncident(status)||(meter!==null&&meter>0))this.db.prepare("UPDATE or_budget SET halted=1 WHERE day=?").run(row.day);
      }
      this.db.exec("COMMIT");
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  /** Explicit migration review for the old halt-on-first-429 policy. No spend or caps are reset. */
  reviewLegacyRateHalt(config:OpenRouterBudget,providerRemaining:number,now=Date.now()){
    this.db.exec("BEGIN IMMEDIATE");try{
      const rows=this.db.prepare("SELECT status,cost,at,settled FROM or_receipts WHERE day=?").all(config.day) as Array<{status:number|null;cost:number|null;at:number;settled:number}>;
      if(!Number.isSafeInteger(providerRemaining)||providerRemaining<1||!rows.length||rows.filter(row=>row.status===429).length!==1||rows.some(row=>!row.settled||isProviderAccessIncident(row.status||0)||(row.cost||0)>0)||now-Math.max(...rows.map(row=>row.at))<60000)throw new Error("Legacy 429 review requires verified remaining quota, one isolated 429, no pending/access/billing failures and at least one minute of backoff.");
      this.db.prepare("UPDATE or_budget SET halted=0 WHERE day=?").run(config.day);
      this.db.prepare("INSERT INTO or_reviews VALUES(?,?,?,?)").run(now,config.day,providerRemaining,"Provider metadata verified; old first-429 halt changed to bounded cooldown; original spend/caps retained");
      this.db.exec("COMMIT");
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
}
export function reserveOpenRouterQuota(target:string,payload:unknown){
  validateOpenRouterTarget(target);
  if(!process.env.OPENROUTER_API_KEY?.trim())throw new Error("OPENROUTER_API_KEY is missing; add it privately to .env.");
  const governor=new OpenRouterGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
  let id:string;try{id=governor.reserve(openRouterBudgetConfig(),String((payload as {model:string}).model));}catch(error){governor.close();throw error;}
  let finished=false;
  return {settle:(status:number,headers:Headers,body?:unknown)=>{
    if(finished)return;
    finished=true;
    const cost=(body as {usage?:{cost?:unknown}}|undefined)?.usage?.cost;
    const now=Date.now();
    const delay=status===429?openRouterCooldownMs(headers,body,now):0;
    try{governor.settle(id,status,cost,delay,now);}finally{governor.close();}
    if(typeof cost==="number"&&cost>0)throw new Error("OpenRouter reported a nonzero charge; account/day halted. Inspect provider billing; no further calls permitted.");
  }};
}
