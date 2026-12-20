import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';

type Obj=Record<string,unknown>;
export interface DailyUsage {provider:'groq'|'cloudflare';scope:string;day:string;observed_at:string;requests:number;tokens:number;neurons:number;limits_hash:string;actor:string}
const table='provider_daily_confirmations';
const dayOf=(now:number)=>new Date(now).toISOString().slice(0,10);
const filename=(env:NodeJS.ProcessEnv)=>env.KLYRO_PROVIDER_QUOTA_DB||path.resolve('data/provider-quota.sqlite');
const hasTable=(db:DatabaseSync,name:string)=>Boolean(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").get(name));
export const groqLimitsHash=(record:Obj,env:NodeJS.ProcessEnv=process.env)=>crypto.createHash('sha256').update(JSON.stringify([record.host,record.model,record.rpm,record.tpm,record.rpd,record.tpd,record.observed_at])).update('\0').update(env.GROQ_API_KEY||'').digest('hex');
export const cloudflareUsageScope=(account:string)=>crypto.createHash('sha256').update(account.toLowerCase()).digest('hex');

export function readDailyUsage(provider:string,scope:string,day:string,env:NodeJS.ProcessEnv=process.env):DailyUsage|undefined{
  if(!fs.existsSync(filename(env)))return;
  const db=new DatabaseSync(filename(env),{readOnly:true});
  try{
    if(!hasTable(db,table))return;
    const row=db.prepare(`SELECT payload FROM ${table} WHERE provider=? AND scope=? AND day=?`).get(provider,scope,day) as {payload:string}|undefined;
    return row?JSON.parse(row.payload) as DailyUsage:undefined;
  }finally{db.close();}
}

/** Operator assertion only. No inference, quota increase, ledger reset or permission grant. */
export function confirmDailyUsage(input:Obj,actor:string,env:NodeJS.ProcessEnv=process.env,now=Date.now()){
  const provider=String(input.provider),day=dayOf(now);
  if(input.confirmed!==true||input.day!==day||!['groq','cloudflare'].includes(String(provider)))throw Error('Confirm the displayed UTC day, usage values and unchanged plan/limits.');
  const integer=(value:unknown)=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0;
  let scope:string,limitsHash='',requests=0,tokens=0,neurons=0;
  if(provider==='groq'){
    if(typeof input.model!=='string'||!input.model||input.model.length>200||!integer(input.requests)||!integer(input.tokens))throw Error('Enter a model, requests used and tokens used as nonnegative integers.');
    const config=env.KLYRO_PROVIDER_LIMITS_FILE;
    if(!config||fs.statSync(config).size>65536)throw Error('A verified Groq limits file is required; daily confirmation cannot invent or change limits.');
    const rows:unknown=JSON.parse(fs.readFileSync(config,'utf8'));
    const matches=Array.isArray(rows)?rows.filter(r=>r&&r.host==='api.groq.com'&&r.model===input.model):[];
    if(matches.length!==1)throw Error('Exactly one existing Groq limits record is required for the selected model.');
    const record=matches[0] as Obj;
    if(![record.rpm,record.tpm,record.rpd,record.tpd].every(v=>integer(v)&&Number(v)>0)||!Number.isFinite(Date.parse(String(record.observed_at)))||Date.parse(String(record.observed_at))>now)throw Error('Existing model limits must be verified positive integers with a valid observation date.');
    scope=`api.groq.com/${input.model}`;limitsHash=groqLimitsHash(record,env);requests=input.requests as number;tokens=input.tokens as number;
  }else{
    if(typeof input.neurons!=='number'||!Number.isFinite(input.neurons)||input.neurons<0||input.neurons>Number.MAX_SAFE_INTEGER)throw Error('Enter account-wide Neurons used as a finite nonnegative number.');
    if(env.CLOUDFLARE_WORKERS_PLAN&&env.CLOUDFLARE_WORKERS_PLAN!=='free')throw Error('The configured Cloudflare plan is not free; daily confirmation cannot change it.');
    const account=env.CLOUDFLARE_ACCOUNT_ID?.trim();
    if(!account||!/^[a-f0-9]{32}$/i.test(account))throw Error('Configure a valid Cloudflare account first.');
    scope=cloudflareUsageScope(account);neurons=input.neurons as number;
  }
  fs.mkdirSync(path.dirname(path.resolve(filename(env))),{recursive:true});
  const db=new DatabaseSync(filename(env));
  let begun=false;
  try{
    db.exec(`PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS ${table}(provider TEXT,scope TEXT,day TEXT,payload TEXT NOT NULL,PRIMARY KEY(provider,scope,day)); BEGIN IMMEDIATE`);begun=true;
    if(provider==='groq'){
      if(hasTable(db,'provider_quota_receipts')&&db.prepare("SELECT 1 FROM provider_quota_receipts WHERE quota_key=? AND json_extract(payload,'$.day')=? LIMIT 1").get(scope,day))throw Error("Today's requests are already recorded. Confirmation cannot reset usage or cooldowns.");
      if(hasTable(db,'provider_quota_state')&&db.prepare("SELECT 1 FROM provider_quota_state WHERE quota_key=? AND json_extract(payload,'$.day')=?").get(scope,day))throw Error("Today's quota state already exists. Preserve its baseline and ledger.");
    }else if(hasTable(db,'cf_budget')&&db.prepare('SELECT 1 FROM cf_budget WHERE account=? AND day=?').get(scope,day))throw Error("Today's Cloudflare usage is already recorded. Preserve its baseline and ledger.");
    const prior=db.prepare(`SELECT payload FROM ${table} WHERE provider=? AND scope=? AND day=?`).get(provider,scope,day) as {payload:string}|undefined;
    const old=prior?JSON.parse(prior.payload) as DailyUsage:undefined;
    const usage:DailyUsage={provider:provider as DailyUsage['provider'],scope,day,observed_at:new Date(now).toISOString(),requests:Math.max(requests,old?.requests||0),tokens:Math.max(tokens,old?.tokens||0),neurons:Math.max(neurons,old?.neurons||0),limits_hash:limitsHash,actor};
    db.prepare(`INSERT INTO ${table} VALUES(?,?,?,?) ON CONFLICT(provider,scope,day) DO UPDATE SET payload=excluded.payload`).run(provider,scope,day,JSON.stringify(usage));
    db.exec('COMMIT');begun=false;
    return {status:'OPERATOR_CONFIRMED',provider,model:provider==='groq'?input.model:null,day,inference_dispatched:false,limits_changed:false};
  }catch(error){if(begun)db.exec('ROLLBACK');throw error;}finally{db.close();}
}
