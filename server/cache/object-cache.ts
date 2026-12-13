import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/**
 * Shared Content-Addressed Cache & Object-Store Abstraction (Workstreams 1.5 & 3.1)
 *
 * Keys are strictly composite:
 *   sha256(content_sha256 | tool_name | tool_version | canonical_args | rules_version)
 * Any change in tool version, CLI/worker arguments, or rule-set version
 * automatically invalidates prior entries without stale reuse.
 *
 * Supports both LocalFilesystemObjectStore (atomic write via temp+rename) and
 * S3CompatibleObjectStore (AWS SigV4 HTTP client for MinIO/S3/R2).
 */

export interface ObjectStore {
  readonly backend: "local" | "s3_compatible";
  get(key: string): Promise<Buffer | null>;
  put(key: string, value: Buffer): Promise<void>;
  delete(key: string): Promise<void>;
  has(key: string): Promise<boolean>;
}

export interface CacheKeyComponents {
  contentSha256: string;
  toolName: string;
  toolVersion: string;
  args: Record<string, unknown>;
  rulesVersion: string;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export function computeCompositeResultCacheKey(parts: CacheKeyComponents): string {
  const payload = [
    parts.contentSha256.toLowerCase(),
    parts.toolName,
    parts.toolVersion,
    canonicalJson(parts.args),
    parts.rulesVersion,
  ].join("|");
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function assertSafeObjectKey(key: string): string {
  if (!/^[a-zA-Z0-9._/-]{1,256}$/.test(key) || key.includes("..") || key.startsWith("/")) {
    throw new Error(`Invalid object store key: ${key}`);
  }
  return key;
}

export class LocalFilesystemObjectStore implements ObjectStore {
  readonly backend = "local" as const;
  private readonly baseDir: string;

  constructor(baseDir: string) {
    this.baseDir = path.resolve(baseDir);
    fs.mkdirSync(this.baseDir, { recursive: true });
  }

  private resolveKeyPath(key: string): string {
    const safe = assertSafeObjectKey(key);
    const full = path.resolve(this.baseDir, safe);
    if (!full.startsWith(this.baseDir + path.sep)) {
      throw new Error(`Object store key escapes base directory: ${key}`);
    }
    return full;
  }

  async get(key: string): Promise<Buffer | null> {
    const full = this.resolveKeyPath(key);
    try {
      return await fs.promises.readFile(full);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  async put(key: string, value: Buffer): Promise<void> {
    const full = this.resolveKeyPath(key);
    await fs.promises.mkdir(path.dirname(full), { recursive: true });
    const tmp = `${full}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    await fs.promises.writeFile(tmp, value);
    await fs.promises.rename(tmp, full);
  }

  async delete(key: string): Promise<void> {
    const full = this.resolveKeyPath(key);
    try {
      await fs.promises.unlink(full);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }

  async has(key: string): Promise<boolean> {
    const full = this.resolveKeyPath(key);
    try {
      await fs.promises.access(full);
      return true;
    } catch {
      return false;
    }
  }
}

export interface S3StoreConfig {
  endpoint: string; // e.g. https://s3.us-east-1.amazonaws.com or http://127.0.0.1:9000
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  prefix?: string;
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data).digest();
}

export class S3CompatibleObjectStore implements ObjectStore {
  readonly backend = "s3_compatible" as const;
  private readonly cfg: S3StoreConfig;

  constructor(cfg: S3StoreConfig) {
    this.cfg = cfg;
  }

  private buildSignedRequest(method: "GET" | "PUT" | "DELETE" | "HEAD", key: string, body?: Buffer) {
    const safeKey = assertSafeObjectKey(key);
    const fullKey = this.cfg.prefix ? `${this.cfg.prefix.replace(/\/+$/, "")}/${safeKey}` : safeKey;
    const base = new URL(this.cfg.endpoint);
    const canonicalUri = `/${encodeURIComponent(this.cfg.bucket)}/${fullKey.split("/").map(encodeURIComponent).join("/")}`;
    const url = `${base.origin}${canonicalUri}`;

    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = crypto.createHash("sha256").update(body ?? Buffer.alloc(0)).digest("hex");

    const headers: Record<string, string> = {
      host: base.host,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
    };
    const signedHeaders = Object.keys(headers).sort().join(";");
    const canonicalHeaders = Object.keys(headers)
      .sort()
      .map((k) => `${k}:${headers[k]}\n`)
      .join("");

    const canonicalRequest = [method, canonicalUri, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const credentialScope = `${dateStamp}/${this.cfg.region}/s3/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      credentialScope,
      crypto.createHash("sha256").update(canonicalRequest).digest("hex"),
    ].join("\n");

    const kDate = hmacSha256(`AWS4${this.cfg.secretAccessKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, this.cfg.region);
    const kService = hmacSha256(kRegion, "s3");
    const kSigning = hmacSha256(kService, "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    headers.Authorization = `AWS4-HMAC-SHA256 Credential=${this.cfg.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    return { url, headers };
  }

  async get(key: string): Promise<Buffer | null> {
    const { url, headers } = this.buildSignedRequest("GET", key);
    const res = await fetch(url, { method: "GET", headers });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`S3 GET ${key} failed with HTTP ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  }

  async put(key: string, value: Buffer): Promise<void> {
    const { url, headers } = this.buildSignedRequest("PUT", key, value);
    const res = await fetch(url, { method: "PUT", headers, body: new Uint8Array(value) });
    if (!res.ok) throw new Error(`S3 PUT ${key} failed with HTTP ${res.status}`);
  }

  async delete(key: string): Promise<void> {
    const { url, headers } = this.buildSignedRequest("DELETE", key);
    const res = await fetch(url, { method: "DELETE", headers });
    if (!res.ok && res.status !== 404) throw new Error(`S3 DELETE ${key} failed with HTTP ${res.status}`);
  }

  async has(key: string): Promise<boolean> {
    const { url, headers } = this.buildSignedRequest("HEAD", key);
    const res = await fetch(url, { method: "HEAD", headers });
    return res.ok;
  }
}

export interface CacheStats {
  backend: "local" | "s3_compatible";
  hits: number;
  misses: number;
  writes: number;
  hit_rate: number;
}

export class SharedResultCache {
  private readonly store: ObjectStore;
  private readonly memL1 = new Map<string, { value: unknown; expiresAt: number }>();
  private readonly l1MaxEntries: number;
  private hits = 0;
  private misses = 0;
  private writes = 0;

  constructor(store: ObjectStore, l1MaxEntries = 512) {
    this.store = store;
    this.l1MaxEntries = l1MaxEntries;
  }

  async getJson<T>(parts: CacheKeyComponents): Promise<{ hit: boolean; key: string; value: T | null }> {
    const key = computeCompositeResultCacheKey(parts);
    const l1 = this.memL1.get(key);
    if (l1 && l1.expiresAt > Date.now()) {
      this.hits++;
      return { hit: true, key, value: l1.value as T };
    }
    const raw = await this.store.get(`cache/${key.slice(0, 2)}/${key}.json`);
    if (!raw) {
      this.misses++;
      return { hit: false, key, value: null };
    }
    const parsed = JSON.parse(raw.toString("utf8")) as { key_parts: CacheKeyComponents; value: T };
    this.setL1(key, parsed.value);
    this.hits++;
    return { hit: true, key, value: parsed.value };
  }

  async setJson<T>(parts: CacheKeyComponents, value: T): Promise<string> {
    const key = computeCompositeResultCacheKey(parts);
    const payload = Buffer.from(
      JSON.stringify({ key, key_parts: parts, cached_at: new Date().toISOString(), value }),
      "utf8",
    );
    await this.store.put(`cache/${key.slice(0, 2)}/${key}.json`, payload);
    this.setL1(key, value);
    this.writes++;
    return key;
  }

  private setL1(key: string, value: unknown) {
    if (this.memL1.size >= this.l1MaxEntries) {
      const oldest = this.memL1.keys().next().value;
      if (oldest) this.memL1.delete(oldest);
    }
    this.memL1.set(key, { value, expiresAt: Date.now() + 10 * 60_000 });
  }

  getStats(): CacheStats {
    const total = this.hits + this.misses;
    return {
      backend: this.store.backend,
      hits: this.hits,
      misses: this.misses,
      writes: this.writes,
      hit_rate: total > 0 ? Math.round((this.hits / total) * 10000) / 10000 : 0,
    };
  }
}
