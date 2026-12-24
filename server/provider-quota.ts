import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { reserveCloudflareQuota } from "./cloudflare-ai.ts";
import {reserveOpenRouterQuota} from "./openrouter-ai.ts";
import {readDailyUsage,groqLimitsHash} from './daily-usage.ts';
import {isProviderAccessIncident} from './provider-access-incident.ts';

export interface ProviderLimits {
  host: string; model: string; rpm: number; tpm: number; rpd: number; tpd: number;
  observed_at: string; requests_used_today: number; tokens_used_today: number;
}
interface Usage { day: string; requests: number; tokens: number; request_balance: number; token_balance: number; updated: number; blocked_until: number; consecutive_429: number; daily_remaining?: number; daily_reset?: number; minute_tokens_remaining?: number; minute_reset?: number; verified_requests_floor?:number; verified_tokens_floor?:number }
export interface QuotaReservation { id: string; key: string; day: string; tokens: number; timestamp: number }
export class QuotaBlockedError extends Error {
  constructor(message: string, public retryAfterMs = 0) { super(message); this.name = "QuotaBlockedError"; }
}
export function retryAfterMs(value: string | null, now = Date.now()): number {
  if (!value) return 0;
  if (/^\d+(\.\d+)?$/.test(value)) return Math.ceil(Number(value) * 1000);
  const date = Date.parse(value);
  if (Number.isFinite(date)) return Math.max(0, date - now);
  return 0;
}
export function resetDurationMs(value: string | null): number {
  if (!value || !/^(?:\d+(?:\.\d+)?(?:ms|h|m|s))+$/.test(value)) return 60_000;
  return [...value.matchAll(/(\d+(?:\.\d+)?)(ms|h|m|s)/g)].reduce((sum, m) => sum + Number(m[1]) * ({ ms: 1, h: 3600000, m: 60000, s: 1000 }[m[2]] || 0), 0);
}
const dayOf = (now: number) => new Date(now).toISOString().slice(0, 10);
export function normalizeProviderUsage(body: unknown): { tokens: number | undefined; basis: string } {
  const usage = body && typeof body === "object" ? (body as { usage?: Record<string, unknown> }).usage : undefined;
  if (!usage || typeof usage !== "object") return { tokens: undefined, basis: "conservative_reservation_no_usage" };
  const valid = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
  const total = valid(usage.total_tokens) ? usage.total_tokens : undefined;
  const components = valid(usage.prompt_tokens) && valid(usage.completion_tokens) && Number.isSafeInteger(usage.prompt_tokens + usage.completion_tokens) ? usage.prompt_tokens + usage.completion_tokens : undefined;
  if (components !== undefined && (total === undefined || total < components)) return { tokens: components, basis: "reported_components_inconsistent_total" };
  return { tokens: total, basis: total === undefined ? "conservative_reservation_no_valid_usage" : "reported_total" };
}

/** SQLite transactions serialize reservations across API/worker processes sharing this file. */
export class ProviderQuotaGovernor {
  private db: DatabaseSync;
  constructor(filename: string) {
    fs.mkdirSync(path.dirname(path.resolve(filename)), { recursive: true });
    this.db = new DatabaseSync(filename);
    this.db.exec("PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS provider_quota_state (quota_key TEXT PRIMARY KEY, payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS provider_quota_receipts (id TEXT PRIMARY KEY, quota_key TEXT NOT NULL, payload TEXT NOT NULL, settled INTEGER NOT NULL DEFAULT 0);");
    this.db.exec("CREATE INDEX IF NOT EXISTS quota_receipt_window ON provider_quota_receipts(quota_key,json_extract(payload,'$.timestamp'));");
    this.db.exec("CREATE TABLE IF NOT EXISTS provider_access_incidents (host TEXT NOT NULL, day TEXT NOT NULL, status INTEGER NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(host,day));");
  }
  close() { this.db.close(); }
  private read(key: string, limits: ProviderLimits, now: number): Usage {
    const row = this.db.prepare("SELECT payload FROM provider_quota_state WHERE quota_key=?").get(key) as { payload: string } | undefined;
    const prior = row ? JSON.parse(row.payload) as Usage : null;
    const day = dayOf(now);
    const state: Usage = prior?.day === day ? prior : { day, requests: 0, tokens: 0, request_balance: Math.floor(limits.rpm * .8), token_balance: Math.floor(limits.tpm * .8), updated: now, blocked_until: 0, consecutive_429: 0 };
    // A newly verified account observation can tighten an existing ledger. Max
    // avoids charging usage twice when the observation includes Klyro traffic.
    if(dayOf(Date.parse(limits.observed_at))===day){
      state.verified_requests_floor=Math.max(state.verified_requests_floor??0,limits.requests_used_today);
      state.verified_tokens_floor=Math.max(state.verified_tokens_floor??0,limits.tokens_used_today);
      state.requests=Math.max(state.requests,state.verified_requests_floor);
      state.tokens=Math.max(state.tokens,state.verified_tokens_floor);
    }
    if (prior && prior.day !== day) {
      state.blocked_until = prior.blocked_until;
      if (prior.daily_reset && now < prior.daily_reset) { state.daily_remaining = prior.daily_remaining; state.daily_reset = prior.daily_reset; }
    }
    const elapsed = Math.max(0, now - state.updated) / 60000;
    state.request_balance = Math.min(Math.floor(limits.rpm * .8), state.request_balance + elapsed * limits.rpm * .8);
    state.token_balance = Math.min(Math.floor(limits.tpm * .8), state.token_balance + elapsed * limits.tpm * .8);
    state.updated = now;
    if (state.minute_reset && now >= state.minute_reset) { delete state.minute_tokens_remaining; delete state.minute_reset; }
    return state;
  }
  private save(key: string, state: Usage) { this.db.prepare("INSERT INTO provider_quota_state VALUES(?,?) ON CONFLICT(quota_key) DO UPDATE SET payload=excluded.payload").run(key, JSON.stringify(state)); }
  private accessIncident(host:string,now:number){
    return this.db.prepare('SELECT status FROM provider_access_incidents WHERE host=? AND day=?').get(host,dayOf(now)) as {status:number}|undefined;
  }
  private transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try { const result = fn(); this.db.exec("COMMIT"); return result; }
    catch (error) { this.db.exec("ROLLBACK"); throw error; }
  }
  plan(limits: ProviderLimits, tokens: number, now = Date.now()) {
    if (!Number.isSafeInteger(tokens) || tokens < 1) throw new Error("Invalid token estimate");
    const state = this.read(`${limits.host}/${limits.model}`, limits, now);
    const dailyRemaining = Math.max(0, Math.min(
      Math.floor(limits.rpd * .5) - state.requests,
      Math.floor((Math.floor(limits.tpd * .5) - state.tokens) / tokens),
      state.daily_remaining ?? Infinity,
    ));
    const maxRequestsToday = this.accessIncident(limits.host,now) || state.consecutive_429 >= 3 || tokens > Math.floor(limits.tpm * .8) || Math.floor(limits.rpm * .8) < 1 ? 0 : dailyRemaining;
    return { model: limits.model, max_requests_today: maxRequestsToday, requests_used: state.requests, tokens_used: state.tokens, estimated_tokens_per_request: tokens, minute_request_capacity: Math.floor(limits.rpm * .8), minute_token_capacity: Math.floor(limits.tpm * .8), blocked_until: state.blocked_until, consecutive_429: state.consecutive_429 };
  }
  /** Advisory only. Actual dispatch still reserves atomically; provider headers can tighten a batch. */
  batchPlan(limits:ProviderLimits,reservations:number[],now=Date.now()){
    if(!reservations.length||reservations.some(tokens=>!Number.isSafeInteger(tokens)||tokens<1))throw new Error("Batch requires positive integer token reservations.");
    const state=this.read(`${limits.host}/${limits.model}`,limits,now),count=reservations.length,total=reservations.reduce((a,b)=>a+b,0),rpm=Math.floor(limits.rpm*.8),tpm=Math.floor(limits.tpm*.8);
    if(count>rpm||total>tpm)throw new QuotaBlockedError("Whole batch exceeds the existing 80% minute budget; reduce the batch, never raise ceilings.");
    if(this.accessIncident(limits.host,now)||state.consecutive_429>=3||state.requests+count>Math.floor(limits.rpd*.5)||state.tokens+total>Math.floor(limits.tpd*.5)||(state.daily_remaining!==undefined&&state.daily_remaining<count))throw new QuotaBlockedError("Whole batch exceeds remaining daily/provider quota or account is halted.");
    let wait=Math.max(0,state.blocked_until-now,(count-state.request_balance)/(limits.rpm*.8)*60000,(total-state.token_balance)/(limits.tpm*.8)*60000);
    const recent=this.db.prepare("SELECT json_extract(payload,'$.timestamp') AS at,json_extract(payload,'$.tokens') AS tokens FROM provider_quota_receipts WHERE quota_key=? AND json_extract(payload,'$.timestamp')>? ORDER BY at").all(`${limits.host}/${limits.model}`,now-60000) as Array<{at:number;tokens:number}>;
    let rollingCount=recent.length,rollingTokens=recent.reduce((sum,row)=>sum+row.tokens,0);
    for(const row of recent){if(rollingCount+count<=rpm&&rollingTokens+total<=tpm)break;wait=Math.max(wait,row.at+60001-now);rollingCount--;rollingTokens-=row.tokens;}
    if(state.minute_tokens_remaining!==undefined&&state.minute_tokens_remaining<total)wait=Math.max(wait,(state.minute_reset||now+60000)-now);
    return {planned_requests:count,planned_tokens:total,retry_after_ms:Math.ceil(wait),scope:"ADVISORY_NO_RESERVATION_HEADERS_AND_LOCAL_BUDGET"};
  }
  reserve(limits: ProviderLimits, tokens: number, now = Date.now()): QuotaReservation {
    if (!Number.isSafeInteger(tokens) || tokens < 1) throw new Error("Invalid token reservation");
    return this.transaction(() => {
      const key = `${limits.host}/${limits.model}`;
      const state = this.read(key, limits, now);
      const incident=this.accessIncident(limits.host,now);
      if(incident)throw new QuotaBlockedError(`Provider halted after HTTP ${incident.status}; review provider access.`);
      if (state.consecutive_429 >= 3) throw new QuotaBlockedError("Provider halted after three consecutive 429 responses; resume next UTC day.");
      if (state.blocked_until > now) throw new QuotaBlockedError("Provider retry-after cooldown active.", state.blocked_until - now);
      if (state.requests + 1 > Math.floor(limits.rpd * .5) || state.tokens + tokens > Math.floor(limits.tpd * .5) || (state.daily_remaining !== undefined && state.daily_remaining < 1)) throw new QuotaBlockedError("Daily 50% quota budget exhausted; resume next UTC day.");
      if (tokens > Math.floor(limits.tpm * .8)) throw new QuotaBlockedError("Request token reservation exceeds the 80% per-minute token ceiling.");
      const rolling = this.db.prepare("SELECT COUNT(*) AS requests, COALESCE(SUM(json_extract(payload,'$.tokens')),0) AS tokens, MIN(json_extract(payload,'$.timestamp')) AS oldest FROM provider_quota_receipts WHERE quota_key=? AND json_extract(payload,'$.timestamp')>?").get(key, now - 60_000) as { requests: number; tokens: number; oldest: number | null };
      if (rolling.requests + 1 > Math.floor(limits.rpm * .8) || rolling.tokens + tokens > Math.floor(limits.tpm * .8)) throw new QuotaBlockedError("Rolling-minute quota unavailable.", Math.max(100, (rolling.oldest || now) + 60_001 - now));
      if (state.request_balance < 1 || state.token_balance < tokens || (state.minute_tokens_remaining !== undefined && state.minute_tokens_remaining < tokens)) {
        const wait = Math.max((1 - state.request_balance) / (limits.rpm * .8), (tokens - state.token_balance) / (limits.tpm * .8), 0) * 60000;
        throw new QuotaBlockedError("Per-minute quota unavailable.", Math.ceil(Math.max(wait, state.minute_reset ? state.minute_reset - now : 0, 100)));
      }
      state.requests++; state.tokens += tokens; state.request_balance--; state.token_balance -= tokens;
      if (state.daily_remaining !== undefined) state.daily_remaining--;
      if (state.minute_tokens_remaining !== undefined) state.minute_tokens_remaining -= tokens;
      const reservation = { id: crypto.randomUUID(), key, day: state.day, tokens, timestamp: now };
      this.save(key, state);
      this.db.prepare("INSERT INTO provider_quota_receipts(id,quota_key,payload) VALUES(?,?,?)").run(reservation.id, key, JSON.stringify(reservation));
      return reservation;
    });
  }
  settle(limits: ProviderLimits, reservation: QuotaReservation, status: number, headers: Headers, actualTokens?: number, now = Date.now()): void {
    this.transaction(() => {
      const row = this.db.prepare("SELECT settled,payload FROM provider_quota_receipts WHERE id=? AND quota_key=?").get(reservation.id, reservation.key) as { settled: number; payload: string } | undefined;
      if (!row || row.settled) return;
      const receipt = JSON.parse(row.payload) as QuotaReservation;
      const state = this.read(reservation.key, limits, now);
      if(isProviderAccessIncident(status)){
        this.db.prepare('INSERT INTO provider_access_incidents VALUES (?,?,?,?) ON CONFLICT(host,day) DO NOTHING').run(limits.host,dayOf(now),status,now);
      }
      const actual = Number.isSafeInteger(actualTokens) && actualTokens! >= 0 ? actualTokens! : receipt.tokens;
      if (state.day === receipt.day) state.tokens = Math.max(state.verified_tokens_floor??0, state.tokens + actual - receipt.tokens);
      else state.tokens += actual; // Cross-midnight work is conservatively charged again.
      state.token_balance = Math.min(Math.floor(limits.tpm * .8), state.token_balance + (now - receipt.timestamp < 60_000 ? receipt.tokens : 0) - actual);
      if (status === 429) {
        state.consecutive_429++;
        state.blocked_until = Math.max(state.blocked_until, now + Math.max(retryAfterMs(headers.get("retry-after"), now), 1000 * 2 ** state.consecutive_429) + Math.floor(Math.random() * 250));
      } else if (status >= 200 && status < 300) state.consecutive_429 = 0;
      // Groq's requests headers are DAILY; tokens headers are PER MINUTE, never interchangeable.
      if (limits.host === "api.groq.com") {
        const read = (name: string) => { const value = headers.get(name); return value !== null && /^\d+$/.test(value) ? Number(value) : undefined; };
        const dailyLimit = Math.min(limits.rpd, read("x-ratelimit-limit-requests") ?? limits.rpd);
        const remainingRequests = read("x-ratelimit-remaining-requests");
        if (remainingRequests !== undefined) state.daily_remaining = Math.min(state.daily_remaining ?? Infinity, Math.max(0, remainingRequests - Math.ceil(dailyLimit * .5)));
        if (remainingRequests !== undefined) state.daily_reset = Math.max(state.daily_reset || 0, now + resetDurationMs(headers.get("x-ratelimit-reset-requests")));
        const minuteLimit = Math.min(limits.tpm, read("x-ratelimit-limit-tokens") ?? limits.tpm);
        const remainingTokens = read("x-ratelimit-remaining-tokens");
        if (remainingTokens !== undefined) { state.minute_tokens_remaining = Math.min(state.minute_tokens_remaining ?? Infinity, Math.max(0, remainingTokens - Math.ceil(minuteLimit * .2))); state.minute_reset = Math.max(state.minute_reset || 0, now + resetDurationMs(headers.get("x-ratelimit-reset-tokens"))); }
      }
      this.save(reservation.key, state);
      this.db.prepare("UPDATE provider_quota_receipts SET settled=1,payload=? WHERE id=?").run(JSON.stringify({ ...receipt, tokens: actual, timestamp: Math.max(receipt.timestamp, now) }), reservation.id);
    });
  }
}

export function readProviderLimits(host: string, model: string): ProviderLimits {
  const filename = process.env.KLYRO_PROVIDER_LIMITS_FILE;
  if (!filename) throw new Error("Remote inference requires KLYRO_PROVIDER_LIMITS_FILE with verified console quotas and today's prior usage; no quota is guessed.");
  if (fs.statSync(filename).size > 65536) throw new Error("Provider quota configuration exceeds the 64 KiB bound.");
  const rows: unknown = JSON.parse(fs.readFileSync(filename, "utf8"));
  if (!Array.isArray(rows)) throw new Error("Provider quota configuration must be an array.");
  const matches = rows.filter(r => r?.host === host && r?.model === model);
  if (matches.length !== 1) throw new Error("Exactly one verified quota record is required for this provider/model.");
  let record = matches[0] as ProviderLimits;
  const confirmation=readDailyUsage('groq',`${host}/${model}`,dayOf(Date.now()));
  const observed=Date.parse(record.observed_at),observedToday=Number.isFinite(observed)&&dayOf(observed)===dayOf(Date.now());
  if(confirmation&&confirmation.limits_hash===groqLimitsHash(record as unknown as Record<string,unknown>))record={...record,observed_at:confirmation.observed_at,requests_used_today:Math.max(confirmation.requests,observedToday?record.requests_used_today:0),tokens_used_today:Math.max(confirmation.tokens,observedToday?record.tokens_used_today:0)};
  if (![record.rpm, record.tpm, record.rpd, record.tpd].every(v => Number.isSafeInteger(v) && v > 0) || ![record.requests_used_today, record.tokens_used_today].every(v => Number.isSafeInteger(v) && v >= 0) || !Number.isFinite(Date.parse(record.observed_at)) || Date.parse(record.observed_at) > Date.now() || dayOf(Date.parse(record.observed_at))!==dayOf(Date.now())) throw new Error("Quota records require positive integer limits and confirmed prior usage observed today (UTC); yesterday's record cannot establish today's usage.");
  return record;
}

export function reserveRemoteQuota(target: string, payload: unknown): { settle: (status: number, headers: Headers, body?: unknown) => void } | null {
  const host = new URL(target).hostname.replace(/^\[|\]$/g, "");
  if (["localhost", "127.0.0.1", "::1"].includes(host)) return null;
  const input = payload && typeof payload === "object" ? payload as Record<string, unknown> : {};
  if (input.stream === true) throw new Error("Governed remote streaming is not yet supported; use stream:false for reconciled accounting.");
  if (typeof input.model !== "string" || !input.model.trim()) throw new Error("Remote inference requires an explicit model for quota accounting.");
  if (host === "api.cloudflare.com") return reserveCloudflareQuota(target,payload);
  if (host === "openrouter.ai") return reserveOpenRouterQuota(target,payload);
  if (host === "gateway.ai.cloudflare.com") throw new Error("Cloudflare gateway billing/fallback routes are disabled in free-only mode. Use the configured direct account endpoint.");
  const limits = readProviderLimits(host, input.model);
  const outputLimit = input.max_completion_tokens ?? input.max_tokens;
  if (typeof outputLimit !== "number" || !Number.isSafeInteger(outputLimit) || outputLimit < 1) throw new Error("Remote inference requires a positive explicit output token bound.");
  const tokens = Buffer.byteLength(JSON.stringify(input)) + outputLimit + 32;
  const governor = new ProviderQuotaGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB || path.resolve("data/provider-quota.sqlite"));
  let receipt: QuotaReservation;
  try { receipt = governor.reserve(limits, tokens); } catch (error) { governor.close(); throw error; }
  let finished = false;
  return { settle: (status, headers, body) => {
    if (finished) return;
    finished = true;
    try {
      governor.settle(limits, receipt, status, headers, normalizeProviderUsage(body).tokens);
    } finally { governor.close(); }
  } };
}
