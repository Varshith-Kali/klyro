import type { DatabaseSync } from "node:sqlite";
import type { Pool } from "pg";
import { compareSemver } from "./aibom-analyzer.ts";
import { escapeLogControlChars, scrubSecrets, type Severity } from "./scanner.ts";

export type OsvEcosystem = "npm" | "PyPI" | "Go" | "crates.io";

export type OsvFreshnessState =
  | "live_cached"
  | "no_vulnerabilities_found"
  | "not_queried"
  | "data_stale"
  | "offline_snapshot"
  | "partial";

export interface OsvQueryPackage {
  ecosystem: OsvEcosystem;
  name: string;
  version: string;
}

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvAffectedRange {
  type: "SEMVER" | "ECOSYSTEM" | "GIT" | string;
  events: OsvRangeEvent[];
}

export interface OsvAffectedEntry {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: OsvAffectedRange[];
  versions?: string[];
}

export interface OsvVulnerabilityRecord {
  id: string;
  aliases?: string[];
  summary: string;
  severity: Severity;
  published?: string;
  modified?: string;
  affected: OsvAffectedEntry[];
  withdrawn?: string;
}

export interface OsvPackageEvaluation {
  ecosystem: OsvEcosystem;
  name: string;
  version: string;
  freshness: OsvFreshnessState;
  fetched_at: string | null;
  advisories: Array<{
    id: string;
    aliases: string[];
    severity: Severity;
    summary: string;
    url: string;
  }>;
  error?: string;
}

export interface OsvBatchResult {
  freshness: OsvFreshnessState;
  queried_count: number;
  cache_hits: number;
  live_fetches: number;
  fetched_at: string | null;
  ttl_seconds: number;
  results: OsvPackageEvaluation[];
  warnings: string[];
}

export interface OsvCacheStore {
  get(key: string): Promise<{ payload_json: string; fetched_at: string; ttl_seconds: number } | null>;
  set(key: string, ecosystem: string, pkgName: string, version: string, payloadJson: string, ttlSeconds: number): Promise<void>;
}

export class MemoryOsvCacheStore implements OsvCacheStore {
  private readonly map = new Map<string, { payload_json: string; fetched_at: string; ttl_seconds: number }>();
  async get(key: string) {
    return this.map.get(key) || null;
  }
  async set(key: string, _eco: string, _pkg: string, _ver: string, payloadJson: string, ttlSeconds: number) {
    this.map.set(key, { payload_json: payloadJson, fetched_at: new Date().toISOString(), ttl_seconds: ttlSeconds });
  }
  setWithTimestamp(key: string, payloadJson: string, fetchedAtIso: string, ttlSeconds: number) {
    this.map.set(key, { payload_json: payloadJson, fetched_at: fetchedAtIso, ttl_seconds: ttlSeconds });
  }
}

export class SqliteOsvCacheStore implements OsvCacheStore {
  private readonly db: DatabaseSync;
  constructor(db: DatabaseSync) {
    this.db = db;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS osv_cache (
        cache_key TEXT PRIMARY KEY,
        ecosystem TEXT NOT NULL,
        package_name TEXT NOT NULL,
        version TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        ttl_seconds INTEGER NOT NULL DEFAULT 86400
      );
    `);
  }

  async get(key: string) {
    const row = this.db
      .prepare("SELECT payload_json, fetched_at, ttl_seconds FROM osv_cache WHERE cache_key = ?")
      .get(key) as { payload_json: string; fetched_at: string; ttl_seconds: number } | undefined;
    return row || null;
  }

  async set(key: string, ecosystem: string, pkgName: string, version: string, payloadJson: string, ttlSeconds: number) {
    this.db
      .prepare(
        `INSERT INTO osv_cache (cache_key, ecosystem, package_name, version, payload_json, fetched_at, ttl_seconds)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(cache_key) DO UPDATE SET
           payload_json = excluded.payload_json,
           fetched_at = excluded.fetched_at,
           ttl_seconds = excluded.ttl_seconds`,
      )
      .run(key, ecosystem, pkgName, version, payloadJson, new Date().toISOString(), ttlSeconds);
  }
}

export class PostgresOsvCacheStore implements OsvCacheStore {
  private readonly pool: Pool;
  constructor(pool: Pool) {
    this.pool = pool;
  }

  async get(key: string) {
    const res = await this.pool.query(
      "SELECT payload_json, fetched_at, ttl_seconds FROM osv_cache WHERE cache_key = $1",
      [key],
    );
    if (res.rowCount === 0) return null;
    const row = res.rows[0] as { payload_json: unknown; fetched_at: Date | string; ttl_seconds: number };
    return {
      payload_json: typeof row.payload_json === "string" ? row.payload_json : JSON.stringify(row.payload_json),
      fetched_at: row.fetched_at instanceof Date ? row.fetched_at.toISOString() : String(row.fetched_at),
      ttl_seconds: Number(row.ttl_seconds || 86400),
    };
  }

  async set(key: string, ecosystem: string, pkgName: string, version: string, payloadJson: string, ttlSeconds: number) {
    await this.pool.query(
      `INSERT INTO osv_cache (cache_key, ecosystem, package_name, version, payload_json, fetched_at, ttl_seconds)
       VALUES ($1, $2, $3, $4, $5::jsonb, NOW(), $6)
       ON CONFLICT (cache_key) DO UPDATE SET
         payload_json = EXCLUDED.payload_json,
         fetched_at = NOW(),
         ttl_seconds = EXCLUDED.ttl_seconds`,
      [key, ecosystem, pkgName, version, payloadJson, ttlSeconds],
    );
  }
}

/**
 * Compares ecosystem version strings across npm, PyPI (PEP 440 basic), Go (v-prefixed),
 * and crates.io SemVer, including pre-release ordering.
 */
export function compareEcosystemVersions(a: string, b: string): number {
  const cleanA = a.trim().replace(/^v/i, "");
  const cleanB = b.trim().replace(/^v/i, "");
  if (cleanA === cleanB) return 0;

  const parse = (v: string) => {
    const [mainPart, ...rest] = v.split(/[-+]/);
    const nums = mainPart.split(".").map((seg) => {
      const m = seg.match(/^(\d+)/);
      return m ? Number.parseInt(m[1], 10) : 0;
    });
    const pre = v.includes("-") ? rest.join("-") : "";
    return { nums, pre };
  };

  const pa = parse(cleanA);
  const pb = parse(cleanB);
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na !== nb) return na - nb;
  }
  if (pa.pre === pb.pre) return compareSemver(cleanA, cleanB);
  if (!pa.pre && pb.pre) return 1; // release > prerelease
  if (pa.pre && !pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre);
}

/**
 * Evaluates whether a given package version falls inside OSV affected ranges/versions
 * for the specified ecosystem and package name.
 */
export function isVersionAffectedByOsvRecord(
  pkg: OsvQueryPackage,
  vuln: OsvVulnerabilityRecord,
): boolean {
  const normTarget = pkg.name.trim().toLowerCase().replace(/_/g, "-");
  const normEco = pkg.ecosystem.toLowerCase();

  for (const aff of vuln.affected || []) {
    const affEco = (aff.package?.ecosystem || "").toLowerCase();
    const affName = (aff.package?.name || "").trim().toLowerCase().replace(/_/g, "-");
    if (affEco && affEco !== normEco) continue;
    if (affName && affName !== normTarget) continue;

    if (Array.isArray(aff.versions) && aff.versions.some((v) => compareEcosystemVersions(v, pkg.version) === 0)) {
      return true;
    }

    for (const range of aff.ranges || []) {
      if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
      let affected = false;
      for (const ev of range.events || []) {
        if (ev.introduced !== undefined) {
          if (ev.introduced === "0" || compareEcosystemVersions(pkg.version, ev.introduced) >= 0) {
            affected = true;
          }
        }
        if (ev.fixed !== undefined && affected) {
          if (compareEcosystemVersions(pkg.version, ev.fixed) >= 0) {
            affected = false;
          }
        }
        if (ev.last_affected !== undefined && affected) {
          if (compareEcosystemVersions(pkg.version, ev.last_affected) > 0) {
            affected = false;
          }
        }
        if (ev.limit !== undefined && affected) {
          if (compareEcosystemVersions(pkg.version, ev.limit) >= 0) {
            affected = false;
          }
        }
      }
      if (affected) return true;
    }
  }
  return false;
}

function mapOsvSeverity(raw: Record<string, unknown>): Severity {
  const dbSpec = raw.database_specific as Record<string, unknown> | undefined;
  const sevStr = typeof dbSpec?.severity === "string" ? dbSpec.severity.toLowerCase() : "";
  if (sevStr === "critical") return "critical";
  if (sevStr === "high") return "high";
  if (sevStr === "moderate" || sevStr === "medium") return "medium";
  if (sevStr === "low") return "low";
  return "medium";
}

async function fetchJsonWithRetry(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxRetries = 3,
): Promise<unknown> {
  let attempt = 0;
  while (true) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { ...init, signal: ctrl.signal });
      if (resp.status === 429 || resp.status >= 500) {
        if (attempt < maxRetries) {
          attempt++;
          const jitter = Math.floor(Math.random() * 100);
          await new Promise((r) => setTimeout(r, 200 * attempt + jitter));
          continue;
        }
        throw new Error(`OSV API HTTP ${resp.status}`);
      }
      if (!resp.ok) {
        throw new Error(`OSV API HTTP ${resp.status}`);
      }
      return (await resp.json()) as unknown;
    } finally {
      clearTimeout(timer);
    }
  }
}

export interface OsvClientOptions {
  store?: OsvCacheStore;
  apiBaseUrl?: string;
  ttlSeconds?: number;
  timeoutMs?: number;
  offlineOnly?: boolean;
  allowNetwork?: boolean;
}

/**
 * Queries OSV via batch API with persistent SQLite/Postgres caching, TTL freshness
 * tracking, and honest freshness states (`live_cached`, `no_vulnerabilities_found`,
 * `not_queried`, `data_stale`, `offline_snapshot`).
 */
export async function queryOsvBatch(
  packages: OsvQueryPackage[],
  opts: OsvClientOptions = {},
): Promise<OsvBatchResult> {
  const store = opts.store || new MemoryOsvCacheStore();
  const apiBase = (opts.apiBaseUrl || "https://api.osv.dev").replace(/\/+$/, "");
  const ttlSeconds = opts.ttlSeconds ?? 86_400;
  const timeoutMs = opts.timeoutMs ?? 12_000;
  const allowNetwork = opts.allowNetwork !== false && !opts.offlineOnly;

  if (packages.length === 0) {
    return {
      freshness: "not_queried",
      queried_count: 0,
      cache_hits: 0,
      live_fetches: 0,
      fetched_at: null,
      ttl_seconds: ttlSeconds,
      results: [],
      warnings: ["no_versioned_packages_to_query"],
    };
  }

  const results: Array<OsvPackageEvaluation | null> = new Array(packages.length).fill(null);
  const toFetch: Array<{ idx: number; pkg: OsvQueryPackage; key: string; staleFallback?: { payload: OsvPackageEvaluation; fetched_at: string } }> = [];
  const warnings: string[] = [];
  let cacheHits = 0;
  let liveFetches = 0;

  for (let i = 0; i < packages.length; i++) {
    const pkg = packages[i];
    const key = `${pkg.ecosystem}:${pkg.name.toLowerCase()}@${pkg.version}`;
    const cached = await store.get(key);
    if (cached) {
      const ageMs = Date.now() - Date.parse(cached.fetched_at);
      const isFresh = Number.isFinite(ageMs) && ageMs <= cached.ttl_seconds * 1000;
      try {
        const parsed = JSON.parse(cached.payload_json) as OsvPackageEvaluation;
        if (isFresh) {
          cacheHits++;
          results[i] = {
            ...parsed,
            freshness: parsed.freshness === "partial" ? "partial" : parsed.advisories.length > 0 ? "live_cached" : "no_vulnerabilities_found",
            fetched_at: cached.fetched_at,
          };
          continue;
        }
        toFetch.push({ idx: i, pkg, key, staleFallback: { payload: parsed, fetched_at: cached.fetched_at } });
        continue;
      } catch {
        // corrupt cache entry; refetch
      }
    }
    toFetch.push({ idx: i, pkg, key });
  }

  if (toFetch.length > 0) {
    if (!allowNetwork) {
      for (const item of toFetch) {
        if (item.staleFallback) {
          results[item.idx] = {
            ...item.staleFallback.payload,
            freshness: opts.offlineOnly ? "offline_snapshot" : "data_stale",
            fetched_at: item.staleFallback.fetched_at,
          };
        } else {
          results[item.idx] = {
            ecosystem: item.pkg.ecosystem,
            name: item.pkg.name,
            version: item.pkg.version,
            freshness: "not_queried",
            fetched_at: null,
            advisories: [],
          };
        }
      }
    } else {
      try {
        const batchResp = (await fetchJsonWithRetry(
          `${apiBase}/v1/querybatch`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              queries: toFetch.map((item) => ({
                package: { ecosystem: item.pkg.ecosystem, name: item.pkg.name },
                version: item.pkg.version,
              })),
            }),
          },
          timeoutMs,
        )) as { results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }> };

        if(!Array.isArray(batchResp?.results)||batchResp.results.length!==toFetch.length)throw new Error("OSV batch result cardinality does not match requested packages");
        const parsePage=(raw:unknown)=>{
          if(!raw||typeof raw!=="object"||Array.isArray(raw))throw new Error("Invalid OSV result entry");
          const page=raw as {vulns?:Array<{id:string}>;next_page_token?:string};
          if(page.vulns!==undefined&&(!Array.isArray(page.vulns)||page.vulns.some(v=>!v||typeof v.id!=="string"||!v.id||v.id.length>256)))throw new Error("Invalid OSV advisory list");
          if(page.next_page_token!==undefined&&(typeof page.next_page_token!=="string"||page.next_page_token.length>8192))throw new Error("Invalid OSV pagination token");
          return {vulns:page.vulns||[],token:page.next_page_token||""};
        };
        const batchEntries=batchResp.results.map(raw=>({...parsePage(raw),incomplete:false}));
        // Querybatch pagination preserves each package/version; never treat page one as complete.
        for(let index=0;index<batchEntries.length;index++){
          const entry=batchEntries[index],seen=new Set<string>();
          try{
            for(let page=0;entry.token;page++){
              if(page>=8||seen.has(entry.token)||entry.vulns.length>4096)throw new Error("OSV pagination bound or repeated token reached");
              seen.add(entry.token);const item=toFetch[index];
              const next=await fetchJsonWithRetry(`${apiBase}/v1/querybatch`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({queries:[{package:{ecosystem:item.pkg.ecosystem,name:item.pkg.name},version:item.pkg.version,page_token:entry.token}]})},timeoutMs) as {results?:unknown[]};
              if(!Array.isArray(next?.results)||next.results.length!==1)throw new Error("Invalid OSV pagination response cardinality");
              const parsed=parsePage(next.results[0]);entry.vulns.push(...parsed.vulns);entry.token=parsed.token;
            }
          }catch(error){entry.incomplete=true;warnings.push(`osv_pagination_incomplete:${index}:${scrubSecrets(error instanceof Error?error.message:"failed")}`);}
          entry.vulns=[...new Map(entry.vulns.map(v=>[v.id,v])).values()];
        }
        const uniqueIds = new Set<string>();
        for (const entry of batchEntries) {
          for (const v of entry.vulns || []) {
            if (v.id) uniqueIds.add(v.id);
          }
        }
        if(uniqueIds.size>4096)throw new Error("OSV advisory detail bound exceeded; query incomplete");

        // Fetch full advisory details with bounded concurrency (8)
        const detailsById = new Map<string, OsvVulnerabilityRecord>();
        const ids = Array.from(uniqueIds);
        for (let offset = 0; offset < ids.length; offset += 8) {
          const slice = ids.slice(offset, offset + 8);
          await Promise.all(
            slice.map(async (id) => {
              try {
                const raw = (await fetchJsonWithRetry(
                  `${apiBase}/v1/vulns/${encodeURIComponent(id)}`,
                  { method: "GET" },
                  timeoutMs,
                )) as Record<string, unknown>;
                if(raw.id!==id||!Array.isArray(raw.affected))throw new Error("OSV advisory detail identity/schema mismatch");
                detailsById.set(id, {
                  id,
                  aliases: Array.isArray(raw.aliases) ? (raw.aliases as string[]) : [],
                  summary: typeof raw.summary === "string" ? raw.summary : typeof raw.details === "string" ? raw.details.slice(0, 200) : id,
                  severity: mapOsvSeverity(raw),
                  published: typeof raw.published === "string" ? raw.published : undefined,
                  modified: typeof raw.modified === "string" ? raw.modified : undefined,
                  affected: Array.isArray(raw.affected) ? (raw.affected as OsvAffectedEntry[]) : [],
                  withdrawn:typeof raw.withdrawn==="string"?raw.withdrawn:undefined,
                });
              } catch (err) {
                warnings.push(`osv_vuln_detail_fetch_failed:${id}:${scrubSecrets(escapeLogControlChars(err instanceof Error ? err.message : "error"))}`);
              }
            }),
          );
        }

        const nowIso = new Date().toISOString();
        for (let k = 0; k < toFetch.length; k++) {
          const item = toFetch[k];
          const rawList = batchEntries[k]?.vulns || [];
          liveFetches++;
          const advisories: OsvPackageEvaluation["advisories"] = [];
          let incomplete=batchEntries[k].incomplete;
          for (const stub of rawList) {
            const full = detailsById.get(stub.id);
            if (full) {
              if(full.withdrawn)continue;
              // Confirm affected-range match locally as well as trusting OSV batch return
              const confirmed = isVersionAffectedByOsvRecord(item.pkg, full);
              if (confirmed) {
                advisories.push({
                  id: full.id,
                  aliases: full.aliases || [],
                  severity: full.severity,
                  summary: full.summary,
                  url: `https://osv.dev/vulnerability/${full.id}`,
                });
              }
            } else {
              incomplete=true;
              advisories.push({
                id: stub.id,
                aliases: [],
                severity: "info",
                summary: `Unverified OSV batch signal; advisory details/range validation unavailable: ${stub.id}`,
                url: `https://osv.dev/vulnerability/${stub.id}`,
              });
            }
          }
          advisories.sort((a, b) => a.id.localeCompare(b.id));
          const evalRecord: OsvPackageEvaluation = {
            ecosystem: item.pkg.ecosystem,
            name: item.pkg.name,
            version: item.pkg.version,
            freshness: incomplete ? "partial" : advisories.length > 0 ? "live_cached" : "no_vulnerabilities_found",
            fetched_at: nowIso,
            advisories,
          };
          await store.set(item.key, item.pkg.ecosystem, item.pkg.name, item.pkg.version, JSON.stringify(evalRecord), ttlSeconds);
          results[item.idx] = evalRecord;
        }
      } catch (err) {
        const errMsg = scrubSecrets(escapeLogControlChars(err instanceof Error ? err.message : String(err)));
        warnings.push(`osv_live_query_failed:${errMsg}`);
        for (const item of toFetch) {
          if (item.staleFallback) {
            results[item.idx] = {
              ...item.staleFallback.payload,
              freshness: "data_stale",
              fetched_at: item.staleFallback.fetched_at,
              error: errMsg,
            };
          } else {
            results[item.idx] = {
              ecosystem: item.pkg.ecosystem,
              name: item.pkg.name,
              version: item.pkg.version,
              freshness: "not_queried",
              fetched_at: null,
              advisories: [],
              error: errMsg,
            };
          }
        }
      }
    }
  }

  const finalResults = results.filter((r): r is OsvPackageEvaluation => r !== null);
  const states = new Set(finalResults.map((r) => r.freshness));
  let overallFreshness: OsvFreshnessState = "not_queried";
  if (states.has("partial")||(states.has("not_queried")&&states.size>1)) overallFreshness = "partial";
  else if (states.has("data_stale")) overallFreshness = "data_stale";
  else if (states.has("offline_snapshot")) overallFreshness = "offline_snapshot";
  else if (states.has("not_queried") && liveFetches === 0 && cacheHits === 0) overallFreshness = "not_queried";
  else if (finalResults.some((r) => r.advisories.length > 0)) overallFreshness = "live_cached";
  else if (states.has("no_vulnerabilities_found") || states.has("live_cached")) overallFreshness = "no_vulnerabilities_found";

  const newestFetch = finalResults
    .map((r) => r.fetched_at)
    .filter((t): t is string => Boolean(t))
    .sort()
    .pop() || null;

  return {
    freshness: overallFreshness,
    queried_count: finalResults.length,
    cache_hits: cacheHits,
    live_fetches: liveFetches,
    fetched_at: newestFetch,
    ttl_seconds: ttlSeconds,
    results: finalResults,
    warnings,
  };
}
