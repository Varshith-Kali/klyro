import {validateEvidenceToolPayload} from "./evidence-tool-contract.ts";
import crypto from "node:crypto";
import path from "node:path";
import fs from "node:fs";
import { DatabaseSync } from "node:sqlite";
import {isProviderAccessIncident} from './provider-access-incident.ts';
import {readDailyUsage,cloudflareUsageScope} from './daily-usage.ts';

/** Explicit reviewed text models only. Catalog membership alone never implies free eligibility. */
export const CLOUDFLARE_FREE_MODELS = [
  { id: "@cf/ibm-granite/granite-4.0-h-micro", input_neurons_per_million: 1542, output_neurons_per_million: 10158, context_tokens: 131000, reasoning: false, tools: true },
  { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", input_neurons_per_million: 26668, output_neurons_per_million: 204805, context_tokens: 24000, reasoning: false, tools: true },
  { id: "@cf/openai/gpt-oss-120b", input_neurons_per_million: 31818, output_neurons_per_million: 68182, context_tokens: 128000, reasoning: true, tools: true },
  { id: "@cf/openai/gpt-oss-20b", input_neurons_per_million: 18182, output_neurons_per_million: 27273, context_tokens: 128000, reasoning: true, tools: true },
] as const;
export const CF_PRICING_REVIEWED = "2026-12-15";
export class CloudflareRateLimitError extends Error {
  constructor(public retryAfterMs:number){super("Cloudflare conservative rolling-minute request cap reached; wait before retrying.");this.name="CloudflareRateLimitError";}
}
export function cloudflareAccount(environment: NodeJS.ProcessEnv = process.env): string {
  const account = environment.CLOUDFLARE_ACCOUNT_ID?.trim();
  if (!account || !/^[a-f0-9]{32}$/i.test(account)) throw new Error("Set CLOUDFLARE_ACCOUNT_ID to the 32-character account ID from Workers AI → Use REST API.");
  return account.toLowerCase();
}
export function cloudflareEndpoint(environment: NodeJS.ProcessEnv = process.env): string {
  return `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount(environment)}/ai/v1/chat/completions`;
}
export function validateCloudflareTarget(target: string, environment: NodeJS.ProcessEnv = process.env): void {
  const url = new URL(target);
  if (url.origin !== "https://api.cloudflare.com" || url.username || url.password || url.search || url.hash || url.pathname !== new URL(cloudflareEndpoint(environment)).pathname) throw new Error("Cloudflare inference must use the configured account's direct HTTPS chat-completions endpoint; gateways, other accounts and billing routes are blocked.");
}
export function cloudflareModel(model: string) {
  const record = CLOUDFLARE_FREE_MODELS.find(item => item.id === model);
  if (!record) throw new Error("Model is not in the reviewed free text-model list. Paid, deprecated, multimodal and unknown models cannot be selected automatically.");
  return record;
}
export function cloudflareReservation(payload: unknown): { model: string; inputTokens: number; outputTokens: number; neurons: number } {
  if(Date.now()-Date.parse(CF_PRICING_REVIEWED)>30*86400000)throw new Error("Cloudflare free-model/pricing review is older than 30 days; refresh official eligibility/rates before inference.");
  const body = payload && typeof payload === "object" ? payload as Record<string, unknown> : {};
  const model = cloudflareModel(String(body.model || ""));
  const evidenceTool=validateEvidenceToolPayload(body);
  const allowed = new Set(["model", "messages", "max_tokens", "stream", "temperature",...(evidenceTool?["tools","tool_choice"]:[])]);
  if (Object.keys(body).some(key => !allowed.has(key)) || body.stream !== false || !Array.isArray(body.messages) || !body.messages.length || body.messages.length > 8 || (!evidenceTool&&!body.messages.every(m => m && Object.keys(m).every(k=>k==="role"||k==="content") && ["user", "assistant", "system"].includes(m.role) && typeof m.content === "string")) || (body.temperature!==undefined&&(typeof body.temperature!=="number"||!Number.isFinite(body.temperature)||body.temperature<0||body.temperature>2)) || typeof body.max_tokens !== "number" || !Number.isSafeInteger(body.max_tokens) || body.max_tokens < 1 || body.max_tokens > 512) throw new Error("Free-only Cloudflare calls require text messages, stream:false and max_tokens=1..512; only the fixed read-only evidence tool is permitted; other tools, attachments, gateways and provider overrides are rejected.");
  const inputTokens = Buffer.byteLength(JSON.stringify({messages:body.messages,...(evidenceTool?{tools:body.tools}:{})}), "utf8") + 512;
  if (inputTokens + body.max_tokens > Math.min(model.context_tokens, 8192)) throw new Error("Request exceeds the conservative free-only context budget; nothing is truncated.");
  // UTF-8 bytes plus template allowance conservatively bound token counts, not a tokenizer measurement.
  return { model: model.id, inputTokens, outputTokens: body.max_tokens, neurons: Math.ceil((inputTokens * model.input_neurons_per_million + body.max_tokens * model.output_neurons_per_million) / 1_000_000 * 2) };
}

export interface CloudflareBudgetConfig { account: string; day: string; priorNeurons: number; dailyNeurons: number; dailyRequests: number; rpm: number }
export function cloudflareBudgetConfig(now = Date.now(), environment: NodeJS.ProcessEnv = process.env): CloudflareBudgetConfig {
  const day = new Date(now).toISOString().slice(0, 10);
  const configuredAccount=environment.CLOUDFLARE_ACCOUNT_ID?.trim();
  const confirmation=configuredAccount&&/^[a-f0-9]{32}$/i.test(configuredAccount)?readDailyUsage('cloudflare',cloudflareUsageScope(configuredAccount),day,environment):undefined;
  const envPrior=environment.CLOUDFLARE_USAGE_DATE===day?environment.CLOUDFLARE_NEURONS_USED_TODAY:undefined;
  const prior=confirmation?String(Math.max(confirmation.neurons,envPrior&&Number.isFinite(Number(envPrior))?Number(envPrior):0)):envPrior;
  const freePlan=environment.CLOUDFLARE_WORKERS_PLAN==='free'||(!environment.CLOUDFLARE_WORKERS_PLAN&&Boolean(confirmation));
  if (!freePlan || !prior?.trim() || !Number.isFinite(Number(prior)) || Number(prior) < 0) throw new Error("Free-only: Confirm today's Cloudflare account-wide usage in the UI, or configure CLOUDFLARE_WORKERS_PLAN=free, today's UTC CLOUDFLARE_USAGE_DATE and CLOUDFLARE_NEURONS_USED_TODAY (0 only if unused).");
  const daily = Number(environment.CLOUDFLARE_DAILY_NEURON_BUDGET || 5000);
  const requests = Number(environment.CLOUDFLARE_DAILY_REQUEST_BUDGET || 30);
  const rpm = Number(environment.CLOUDFLARE_REQUESTS_PER_MINUTE || 6);
  if (!Number.isSafeInteger(daily) || daily < 1 || daily > 5000 || !Number.isSafeInteger(requests) || requests < 1 || requests > 30 || !Number.isSafeInteger(rpm) || rpm < 1 || rpm > 240) throw new Error("Cloudflare budget must be <=5000 Neurons/day, <=30 platform requests/day and <=240 RPM (default 6). Limits cannot enable paid usage.");
  return { account: cloudflareAccount(environment), day, priorNeurons: Math.ceil(Number(prior)), dailyNeurons: daily, dailyRequests: requests, rpm };
}

/** Keep full conservative reservations even after success; no refunds based on missing/delayed metering. */
export class CloudflareNeuronGovernor {
  private db: DatabaseSync;
  constructor(filename: string) {
    fs.mkdirSync(path.dirname(path.resolve(filename)), { recursive: true });
    this.db = new DatabaseSync(filename);
    this.db.exec("PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS cf_budget (account TEXT, day TEXT, baseline INTEGER NOT NULL, reserved INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0, halted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account,day)); CREATE TABLE IF NOT EXISTS cf_receipts (id TEXT PRIMARY KEY,account TEXT,day TEXT,model TEXT,neurons INTEGER,timestamp INTEGER,status INTEGER,settled INTEGER NOT NULL DEFAULT 0);");
    this.db.exec("BEGIN IMMEDIATE");
    try{const columns=this.db.prepare("PRAGMA table_info(cf_receipts)").all() as Array<{name:string}>;if(!columns.some(column=>column.name==="metered_neurons"))this.db.exec("ALTER TABLE cf_receipts ADD COLUMN metered_neurons REAL");this.db.exec("COMMIT");}catch(error){this.db.exec("ROLLBACK");this.db.close();throw error;}
  }
  close() { this.db.close(); }
  snapshot(config: CloudflareBudgetConfig) {
    const account = crypto.createHash("sha256").update(config.account).digest("hex");
    const row = this.db.prepare("SELECT * FROM cf_budget WHERE account=? AND day=?").get(account,config.day) as { baseline: number; reserved: number; requests: number; halted: number } | undefined;
    const used = Math.max(row?.baseline || 0, config.priorNeurons) + (row?.reserved || 0);
    const metering=this.db.prepare("SELECT COUNT(metered_neurons) AS observed,COALESCE(SUM(metered_neurons),0) AS total FROM cf_receipts WHERE account=? AND day=?").get(account,config.day) as {observed:number;total:number};
    return { day: config.day, budget_neurons: config.dailyNeurons, prior_account_neurons: Math.max(row?.baseline || 0,config.priorNeurons), reserved_neurons: row?.reserved || 0, remaining_neurons: Math.max(0,config.dailyNeurons-used), requests: row?.requests || 0, request_cap: config.dailyRequests, halted: Boolean(row?.halted), accounting: "CONSERVATIVE_ESTIMATE_NOT_PROVIDER_METER", provider_reported_neurons:metering.total,requests_with_neuron_meter:metering.observed,free_allocation_neurons: 10000 };
  }
  reserve(config: CloudflareBudgetConfig, model: string, neurons: number, now=Date.now()) {
    if (!Number.isSafeInteger(neurons) || neurons < 1) throw new Error("Invalid Neuron reservation");
    const account=crypto.createHash("sha256").update(config.account).digest("hex");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("INSERT INTO cf_budget(account,day,baseline) VALUES(?,?,?) ON CONFLICT(account,day) DO UPDATE SET baseline=MAX(baseline,excluded.baseline)").run(account,config.day,config.priorNeurons);
      const state=this.snapshot(config);
      if(state.halted || state.remaining_neurons < neurons || state.requests >= config.dailyRequests) throw new Error("Cloudflare account-wide safety budget exhausted or halted; no paid fallback. Review usage before the next UTC day.");
      const recent=this.db.prepare("SELECT COUNT(*) AS n,MIN(timestamp) AS oldest FROM cf_receipts WHERE account=? AND timestamp>?").get(account,now-60000) as { n:number;oldest:number|null };
      if(recent.n>=config.rpm) throw new CloudflareRateLimitError(Math.max(100,(recent.oldest||now)+60001-now));
      const id=crypto.randomUUID();
      this.db.prepare("UPDATE cf_budget SET reserved=reserved+?,requests=requests+1 WHERE account=? AND day=?").run(neurons,account,config.day);
      this.db.prepare("INSERT INTO cf_receipts(id,account,day,model,neurons,timestamp) VALUES(?,?,?,?,?,?)").run(id,account,config.day,model,neurons,now);
      this.db.exec("COMMIT");return id;
    } catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  settle(id:string,status:number,meteredNeurons?:number) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row=this.db.prepare("SELECT account,day,settled,neurons FROM cf_receipts WHERE id=?").get(id) as {account:string;day:string;settled:number;neurons:number}|undefined;
      const meter=typeof meteredNeurons==="number"&&Number.isFinite(meteredNeurons)&&meteredNeurons>=0?meteredNeurons:null;
      if(row&&!row.settled){this.db.prepare("UPDATE cf_receipts SET status=?,settled=1,metered_neurons=? WHERE id=?").run(status,meter,id);if(status===429||isProviderAccessIncident(status)||(meter!==null&&meter>row.neurons))this.db.prepare("UPDATE cf_budget SET halted=1 WHERE account=? AND day=?").run(row.account,row.day);}
      this.db.exec("COMMIT");
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
}
export function reserveCloudflareQuota(target:string,payload:unknown) {
  validateCloudflareTarget(target);
  if(!process.env.CLOUDFLARE_API_TOKEN?.trim())throw new Error("CLOUDFLARE_API_TOKEN is missing; create an account-scoped Workers AI Read/Edit token.");
  const reservation=cloudflareReservation(payload);
  const config=cloudflareBudgetConfig();
  const governor=new CloudflareNeuronGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
  let id:string;
  try{id=governor.reserve(config,reservation.model,reservation.neurons);}catch(error){governor.close();throw error;}
  let finished=false;
  return {settle:(status:number,_headers:Headers,body?:unknown)=>{if(finished)return;finished=true;const usage=body&&typeof body==="object"?(body as {usage?:{neurons?:number}}).usage:undefined;try{governor.settle(id,status,usage?.neurons);}finally{governor.close();}}};
}
