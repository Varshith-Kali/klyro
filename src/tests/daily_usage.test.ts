import {beforeEach,afterEach,describe,it,expect,vi} from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {confirmDailyUsage,readDailyUsage} from '../../server/daily-usage.ts';
import {readProviderLimits,ProviderQuotaGovernor} from '../../server/provider-quota.ts';
import {cloudflareBudgetConfig,CloudflareNeuronGovernor} from '../../server/cloudflare-ai.ts';

describe('Daily operator usage confirmation: generated controls with real isolated SQLite, no inference',()=>{
  let dir:string,env:NodeJS.ProcessEnv,now:number,day:string;
  const model='openai/gpt-oss-120b';
  beforeEach(()=>{
    now=Date.now();day=new Date(now).toISOString().slice(0,10);
    dir=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-daily-usage-'));
    const limits=path.join(dir,'limits.json');
    fs.writeFileSync(limits,JSON.stringify([{host:'api.groq.com',model,rpm:10,tpm:10000,rpd:100,tpd:100000,observed_at:new Date(now-86400000).toISOString(),requests_used_today:0,tokens_used_today:0}]));
    env={GROQ_API_KEY:'generated-test-credential',KLYRO_PROVIDER_QUOTA_DB:path.join(dir,'quota.sqlite'),KLYRO_PROVIDER_LIMITS_FILE:limits,CLOUDFLARE_ACCOUNT_ID:'a'.repeat(32),CLOUDFLARE_WORKERS_PLAN:'free',CLOUDFLARE_USAGE_DATE:new Date(now-86400000).toISOString().slice(0,10),CLOUDFLARE_NEURONS_USED_TODAY:'0'};
    vi.stubEnv('GROQ_API_KEY',env.GROQ_API_KEY!);
    vi.stubEnv('KLYRO_PROVIDER_QUOTA_DB',env.KLYRO_PROVIDER_QUOTA_DB!);vi.stubEnv('KLYRO_PROVIDER_LIMITS_FILE',limits);
  });
  afterEach(()=>{
    vi.unstubAllEnvs();vi.restoreAllMocks();
    if(path.dirname(path.resolve(dir))!==path.resolve(os.tmpdir())||!path.basename(dir).startsWith('klyro-daily-usage-'))throw Error('Unexpected temporary path');
    fs.rmSync(dir,{recursive:true,force:true});
  });
  const input=(day:string)=>({provider:'groq',model,day,requests:0,tokens:0,confirmed:true});
  it('activates only the selected model without editing caps/config or sending inference',()=>{
    const original=fs.readFileSync(env.KLYRO_PROVIDER_LIMITS_FILE!,'utf8');
    expect(()=>readProviderLimits('api.groq.com',model)).toThrow('today');
    expect(confirmDailyUsage({...input(day),requests:3,tokens:42},'test-admin',env,now)).toMatchObject({inference_dispatched:false,limits_changed:false});
    expect(readProviderLimits('api.groq.com',model)).toMatchObject({requests_used_today:3,tokens_used_today:42,rpd:100,tpm:10000});
    expect(fs.readFileSync(env.KLYRO_PROVIDER_LIMITS_FILE!,'utf8')).toBe(original);
  });
  it('requires actual nonnegative numeric usage, current day and explicit confirmation',()=>{
    for(const change of [{confirmed:false},{day:'2000-01-01'},{requests:-1},{tokens:0.5},{requests:'0'},{provider:'other'}])expect(()=>confirmDailyUsage({...input(day),...change},'admin',env,now)).toThrow();
  });
  it('cannot lower an already confirmed same-day baseline',()=>{
    confirmDailyUsage({...input(day),requests:5,tokens:99},'admin',env,now);
    confirmDailyUsage(input(day),'admin',env,now);
    expect(readProviderLimits('api.groq.com',model)).toMatchObject({requests_used_today:5,tokens_used_today:99});
  });
  it('does not clear local receipts or cooldowns, including across midnight',()=>{
    confirmDailyUsage(input(day),'admin',env,now);
    const limits=readProviderLimits('api.groq.com',model),g=new ProviderQuotaGovernor(env.KLYRO_PROVIDER_QUOTA_DB!);
    const receipt=g.reserve(limits,100,now);
    g.settle(limits,receipt,429,new Headers({'retry-after':'172800'}),100,now);g.close();
    const db=new DatabaseSync(env.KLYRO_PROVIDER_QUOTA_DB!);
    const before=(db.prepare('SELECT payload FROM provider_quota_state').get() as {payload:string}).payload;db.close();
    expect(()=>confirmDailyUsage(input(day),'admin',env,now)).toThrow('already recorded');
    const tomorrow=now+86400000,nextDay=new Date(tomorrow).toISOString().slice(0,10);
    confirmDailyUsage(input(nextDay),'admin',env,tomorrow);
    vi.spyOn(Date,'now').mockReturnValue(tomorrow);
    const nextLimits=readProviderLimits('api.groq.com',model),nextGovernor=new ProviderQuotaGovernor(env.KLYRO_PROVIDER_QUOTA_DB!);
    try{expect(nextGovernor.plan(nextLimits,100,tomorrow).blocked_until).toBeGreaterThan(tomorrow);}finally{nextGovernor.close();}
    const check=new DatabaseSync(env.KLYRO_PROVIDER_QUOTA_DB!);
    try{expect((check.prepare('SELECT payload FROM provider_quota_state').get() as {payload:string}).payload).toBe(before);}finally{check.close();}
  });
  it('invalidates confirmation if source limits change',()=>{
    confirmDailyUsage(input(day),'admin',env,now);
    const rows=JSON.parse(fs.readFileSync(env.KLYRO_PROVIDER_LIMITS_FILE!,'utf8'));rows[0].rpd=200;fs.writeFileSync(env.KLYRO_PROVIDER_LIMITS_FILE!,JSON.stringify(rows));
    expect(()=>readProviderLimits('api.groq.com',model)).toThrow('today');
  });
  it('does not reuse confirmation after the Groq credential changes',()=>{
    confirmDailyUsage(input(day),'admin',env,now);
    vi.stubEnv('GROQ_API_KEY','different-generated-test-credential');
    expect(()=>readProviderLimits('api.groq.com',model)).toThrow('today');
  });
  it('binds Cloudflare confirmation to its account/day and preserves spent budget',()=>{
    confirmDailyUsage({provider:'cloudflare',day,neurons:23,confirmed:true},'admin',env,now);
    const config=cloudflareBudgetConfig(now,env);
    expect(config).toMatchObject({priorNeurons:23,dailyNeurons:5000,dailyRequests:30});
    const governor=new CloudflareNeuronGovernor(env.KLYRO_PROVIDER_QUOTA_DB!);
    try{
      governor.reserve(config,'generated-control',2,now);
      expect(()=>confirmDailyUsage({provider:'cloudflare',day,neurons:0,confirmed:true},'admin',env,now)).toThrow('already recorded');
      expect(governor.snapshot(config)).toMatchObject({requests:1,reserved_neurons:2,prior_account_neurons:23});
    }finally{governor.close();}
    expect(()=>cloudflareBudgetConfig(now,{...env,CLOUDFLARE_ACCOUNT_ID:'b'.repeat(32)})).toThrow('Confirm');
    expect(()=>cloudflareBudgetConfig(now+86400000,env)).toThrow('Confirm');
    expect(()=>cloudflareBudgetConfig(now,{...env,CLOUDFLARE_WORKERS_PLAN:'paid'})).toThrow('Confirm');
  });
  it('does not accept a free assertion for an explicitly paid Cloudflare setup',()=>{
    expect(()=>confirmDailyUsage({provider:'cloudflare',day,neurons:0,confirmed:true},'admin',{...env,CLOUDFLARE_WORKERS_PLAN:'paid'},now)).toThrow('not free');
    expect(readDailyUsage('groq',`api.groq.com/${model}`,day,env)).toBeUndefined();
  });
  it('accepts fractional Neurons and rounds the reservation baseline up conservatively',()=>{
    confirmDailyUsage({provider:'cloudflare',day,neurons:0.25,confirmed:true},'admin',env,now);
    expect(cloudflareBudgetConfig(now,env).priorNeurons).toBe(1);
  });
});
