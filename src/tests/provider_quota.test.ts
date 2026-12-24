import { describe, expect, it,vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { ProviderQuotaGovernor, normalizeProviderUsage, retryAfterMs, resetDurationMs,readProviderLimits, type ProviderLimits } from "../../server/provider-quota.ts";

const now = Date.parse("2026-12-15T12:00:00Z");
const limits: ProviderLimits = { host: "api.groq.com", model: "generated-control", rpm: 10, tpm: 1000, rpd: 100, tpd: 10000, observed_at: new Date(now).toISOString(), requests_used_today: 0, tokens_used_today: 0 };
describe("quota arithmetic controls; not remote performance benchmarks", () => {
  it("plans batches against provider token headers as well as rolling receipts without spending quota",()=>{
    const governor=new ProviderQuotaGovernor(":memory:");
    try{
      const receipt=governor.reserve(limits,100,now);
      governor.settle(limits,receipt,200,new Headers({"x-ratelimit-limit-tokens":"1000","x-ratelimit-remaining-tokens":"350","x-ratelimit-reset-tokens":"7s"}),50,now);
      expect(governor.batchPlan(limits,[100,100],now+10).retry_after_ms).toBe(6990);
      expect(governor.plan(limits,1,now+10).requests_used).toBe(1);
      expect(()=>governor.batchPlan(limits,[500,500],now+10)).toThrow("Whole batch");
      expect(governor.batchPlan(limits,[100,100],now+7001).retry_after_ms).toBe(0);
    }finally{governor.close();}
  });
  it("rejects yesterday's prior-usage baseline even if less than 24 hours old",()=>{
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"quota-date-")),file=path.join(directory,"limits.json"),previous=process.env.KLYRO_PROVIDER_LIMITS_FILE;
    const clock=vi.spyOn(Date,"now").mockReturnValue(Date.parse("2026-12-16T00:01:00Z"));
    try{
      process.env.KLYRO_PROVIDER_LIMITS_FILE=file;
      fs.writeFileSync(file,JSON.stringify([{...limits,observed_at:"2026-12-15T23:59:00Z"}]));
      expect(()=>readProviderLimits(limits.host,limits.model)).toThrow("today (UTC)");
      fs.writeFileSync(file,JSON.stringify([{...limits,observed_at:"2026-12-16T00:00:00Z"}]));
      expect(readProviderLimits(limits.host,limits.model).rpd).toBe(100);
    }finally{clock.mockRestore();if(previous===undefined)delete process.env.KLYRO_PROVIDER_LIMITS_FILE;else process.env.KLYRO_PROVIDER_LIMITS_FILE=previous;fs.rmSync(directory,{recursive:true,force:true});}
  });
  it("does not undercount a zero total when nonzero provider components are present",()=>{
    expect(normalizeProviderUsage({usage:{total_tokens:0,prompt_tokens:9,completion_tokens:0}})).toEqual({tokens:9,basis:"reported_components_inconsistent_total"});
    expect(normalizeProviderUsage({usage:{total_tokens:12,prompt_tokens:9,completion_tokens:3}}).tokens).toBe(12);
    expect(normalizeProviderUsage({usage:{total_tokens:-1,prompt_tokens:9}}).tokens).toBeUndefined();
  });
  it("shares durable atomic reservations across connections and never overshoots the rolling-minute ceiling", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "quota-control-"));
    const file = path.join(directory, "quota.sqlite");
    const a = new ProviderQuotaGovernor(file), b = new ProviderQuotaGovernor(file);
    try {
      for (let i = 0; i < 8; i++) (i % 2 ? a : b).reserve(limits, 10, now);
      expect(() => b.reserve(limits, 10, now + 30000)).toThrow("Rolling-minute");
      expect(b.plan(limits, 10, now).requests_used).toBe(8);
      expect(() => b.reserve(limits, 10, now + 60001)).not.toThrow();
    } finally { a.close(); b.close(); fs.rmSync(directory, { recursive: true, force: true }); }
  });
  it("reconciles returned usage once, preserves unknown reservations and enforces daily request/token caps", () => {
    const g = new ProviderQuotaGovernor(":memory:");
    try {
      const receipt = g.reserve(limits, 200, now);
      g.settle(limits, receipt, 200, new Headers(), 37, now + 10);
      g.settle(limits, receipt, 200, new Headers(), 37, now + 20);
      expect(g.plan(limits, 10, now + 20).tokens_used).toBe(37);
      g.reserve(limits, 200, now + 30);
      expect(g.plan(limits, 10, now + 30).tokens_used).toBe(237);
      expect(() => g.reserve({ ...limits, rpd: 4 }, 1, now + 40)).toThrow("Daily 50%");
      expect(() => g.reserve({ ...limits, tpd: 474 }, 1, now + 40)).toThrow("Daily 50%");
    } finally { g.close(); }
  });
  it("maps Groq request headers to daily budgets and token headers to minute budgets", () => {
    const g = new ProviderQuotaGovernor(":memory:");
    try {
      const r = g.reserve(limits, 100, now);
      g.settle(limits, r, 200, new Headers({ "x-ratelimit-limit-requests": "100", "x-ratelimit-remaining-requests": "50", "x-ratelimit-limit-tokens": "1000", "x-ratelimit-remaining-tokens": "999", "x-ratelimit-reset-tokens": "7.66s" }), 10, now + 1);
      expect(g.plan(limits,1,now+2).max_requests_today).toBe(0);
      expect(() => g.reserve(limits, 1, now + 2)).toThrow("Daily 50%");
      const other = { ...limits, model: "minute-control" };
      const r2 = g.reserve(other, 100, now);
      g.settle(other, r2, 200, new Headers({ "x-ratelimit-remaining-tokens": "200", "x-ratelimit-reset-tokens": "7.66s" }), 10, now + 1);
      expect(() => g.reserve(other, 1, now + 2)).toThrow("Per-minute");
      expect(() => g.reserve(other, 1, now + 8000)).not.toThrow();
    } finally { g.close(); }
  });
  it("honors a refreshed daily usage floor during an in-flight request and after reopen",()=>{
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"quota-refresh-"));
    const file=path.join(directory,"quota.sqlite");
    let governor=new ProviderQuotaGovernor(file);
    try {
      const reservation=governor.reserve(limits,100,now);
      const fresh={...limits,observed_at:new Date(now+1000).toISOString(),requests_used_today:50,tokens_used_today:5000};
      expect(governor.plan(fresh,1,now+1000)).toMatchObject({max_requests_today:0,requests_used:50,tokens_used:5000});
      expect(()=>governor.reserve(fresh,1,now+1000)).toThrow("Daily 50%");
      governor.settle(fresh,reservation,200,new Headers(),10,now+1001);
      governor.close();
      governor=new ProviderQuotaGovernor(file);
      expect(governor.plan(limits,1,now+2000)).toMatchObject({max_requests_today:0,requests_used:50,tokens_used:5000});
      expect(()=>governor.reserve(limits,1,now+2000)).toThrow("Daily 50%");
    }finally{governor.close();fs.rmSync(directory,{recursive:true,force:true});}
  });
  it("persists cooldown, halts after three 429s and resumes a fresh UTC day", () => {
    const g = new ProviderQuotaGovernor(":memory:");
    try {
      for (let i = 0; i < 3; i++) {
        const time = now + i * 61000;
        const r = g.reserve(limits, 10, time);
        g.settle(limits, r, 429, new Headers({ "retry-after": "2" }), undefined, time);
        expect(() => g.reserve(limits, 10, time + 1)).toThrow(/cooldown|three consecutive/);
      }
      expect(() => g.reserve(limits, 1, now + 360000)).toThrow("three consecutive");
      expect(g.plan(limits,1,now+360000).max_requests_today).toBe(0);
      expect(() => g.reserve(limits, 1, now + 86400000)).not.toThrow();
      expect(retryAfterMs("2")).toBe(2000);
      expect(retryAfterMs("Tue, 15 Dec 2026 12:00:10 GMT", now)).toBe(10000);
      expect(resetDurationMs("2m59.56s")).toBe(179560);
    } finally { g.close(); }
  });
  it("does not discard a provider's remaining daily ceiling at UTC midnight",()=>{
    const g=new ProviderQuotaGovernor(":memory:");
    try {
      const before=Date.parse("2026-12-15T23:59:50Z");
      const r=g.reserve(limits,10,before);
      g.settle(limits,r,200,new Headers({"x-ratelimit-remaining-requests":"50","x-ratelimit-reset-requests":"2h"}),5,before+1);
      expect(()=>g.reserve(limits,10,before+20000)).toThrow("Daily 50%");
    } finally {g.close();}
  });
});
