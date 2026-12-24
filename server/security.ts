import crypto from "node:crypto";
import {localAdminPrincipal} from "./local-admin.ts";
import type { DatabaseSync } from "node:sqlite";
import type express from "express";
import { escapeLogControlChars, scrubSecrets } from "./diagnostic-text.ts";

export type Role = "viewer" | "analyst" | "admin";

export type ApiScope =
  | "read:scans"
  | "write:scans"
  | "read:triage"
  | "write:triage"
  | "write:policies"
  | "run:redteam"
  | "admin:keys"
  | "admin:tenant"
  | "*";

export interface AuthenticatedPrincipal {
  username: string;
  role: Role;
  tenant_id: string;
  scopes: ApiScope[];
  auth_method: "session" | "api_key" | "env_key" | "oidc" | "anonymous" | "local_admin";
  key_id?: string;
}

export interface ApiKeySummary {
  key_id: string;
  tenant_id: string;
  name: string;
  prefix: string;
  role: Role;
  scopes: ApiScope[];
  created_by: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  active: boolean;
}

export interface SigningKeySummary {
  key_id: string;
  status: "active" | "retired" | "revoked";
  public_key_der_hex: string;
  created_at: string;
  rotated_at: string | null;
}

const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

export class SigningKeyring {
  private readonly db: DatabaseSync;
  private readonly privateKeys = new Map<string, crypto.KeyObject>();
  private readonly publicKeys = new Map<string, crypto.KeyObject>();
  private activeKeyId: string;

  constructor(db: DatabaseSync) {
    this.db = db;
    // Load historical public keys from DB (can still verify bundles signed before restart)
    const rows = db.prepare("SELECT * FROM signing_keys ORDER BY created_at ASC").all() as Array<{
      key_id: string;
      status: "active" | "retired" | "revoked";
      public_key_der_hex: string;
      created_at: string;
      rotated_at: string | null;
    }>;
    for (const r of rows) {
      try {
        const pub = crypto.createPublicKey({
          key: Buffer.from(r.public_key_der_hex, "hex"),
          format: "der",
          type: "spki",
        });
        this.publicKeys.set(r.key_id, pub);
      } catch {
        // ignore corrupted row
      }
    }

    // Create a fresh active Ed25519 keypair in memory for this runtime (or rotate over retired DB keys)
    const rotated = this.rotateKey("system-boot");
    this.activeKeyId = rotated.key_id;
  }

  getActiveKey(): { key_id: string; public_key_der_hex: string } {
    const pub = this.publicKeys.get(this.activeKeyId)!;
    const hex = (pub.export({ format: "der", type: "spki" }) as Buffer).toString("hex");
    return { key_id: this.activeKeyId, public_key_der_hex: hex };
  }

  listKeys(): SigningKeySummary[] {
    return this.db
      .prepare("SELECT key_id, status, public_key_der_hex, created_at, rotated_at FROM signing_keys ORDER BY created_at DESC")
      .all() as unknown as SigningKeySummary[];
  }

  rotateKey(_actor: string): SigningKeySummary {
    const now = new Date().toISOString();
    // Retire all currently active keys (they remain usable for verification!)
    this.db
      .prepare("UPDATE signing_keys SET status = 'retired', rotated_at = ? WHERE status = 'active'")
      .run(now);

    const pair = crypto.generateKeyPairSync("ed25519");
    const pubHex = (pair.publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("hex");
    const keyId = `KEY-${crypto.createHash("sha256").update(pubHex).digest("hex").slice(0, 12).toUpperCase()}`;

    this.privateKeys.set(keyId, pair.privateKey);
    this.publicKeys.set(keyId, pair.publicKey);
    this.activeKeyId = keyId;

    this.db
      .prepare(
        "INSERT OR REPLACE INTO signing_keys (key_id, status, public_key_der_hex, created_at, rotated_at) VALUES (?, 'active', ?, ?, NULL)",
      )
      .run(keyId, pubHex, now);

    return {
      key_id: keyId,
      status: "active",
      public_key_der_hex: pubHex,
      created_at: now,
      rotated_at: null,
    };
  }

  sign(message: Buffer | string): { key_id: string; signature_hex: string; verifying_key_hex: string } {
    const priv = this.privateKeys.get(this.activeKeyId);
    if (!priv) throw new Error("Active Ed25519 private key unavailable");
    const buf = typeof message === "string" ? Buffer.from(message, "utf8") : message;
    const signature_hex = crypto.sign(null, buf, priv).toString("hex");
    const { public_key_der_hex } = this.getActiveKey();
    return { key_id: this.activeKeyId, signature_hex, verifying_key_hex: public_key_der_hex };
  }

  verify(message: Buffer | string, sigHex: string, keyId?: string): { valid: boolean; key_id: string | null } {
    const buf = typeof message === "string" ? Buffer.from(message, "utf8") : message;
    let sig: Buffer;
    try {
      sig = Buffer.from(sigHex, "hex");
    } catch {
      return { valid: false, key_id: null };
    }

    if (keyId) {
      const pub = this.publicKeys.get(keyId);
      if (!pub) return { valid: false, key_id: keyId };
      try {
        return { valid: crypto.verify(null, buf, pub, sig), key_id: keyId };
      } catch {
        return { valid: false, key_id: keyId };
      }
    }

    // Try active key first, then all retired keys in keyring
    for (const [id, pub] of this.publicKeys.entries()) {
      try {
        if (crypto.verify(null, buf, pub, sig)) {
          return { valid: true, key_id: id };
        }
      } catch {
        // continue
      }
    }
    return { valid: false, key_id: null };
  }
}

export function createSessionToken(principal: AuthenticatedPrincipal, secret: Buffer): string {
  const payload = Buffer.from(
    JSON.stringify({
      username: principal.username,
      role: principal.role,
      tenant_id: principal.tenant_id,
      scopes: principal.scopes,
      exp: Date.now() + 8 * 3600 * 1000,
    }),
    "utf8",
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

export function verifySessionToken(token: string, secret: Buffer): AuthenticatedPrincipal | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      username: string;
      role: Role;
      tenant_id?: string;
      scopes?: ApiScope[];
      exp: number;
    };
    if (Date.now() > parsed.exp) return null;
    return {
      username: parsed.username,
      role: parsed.role,
      tenant_id: parsed.tenant_id || "default",
      scopes: parsed.scopes || ["*"],
      auth_method: "session",
    };
  } catch {
    return null;
  }
}

type OidcClaims = {
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  sub?: string;
  tenant_id?: string;
  role?: Role;
  scopes?: ApiScope[];
};

const JWKS_CACHE_TTL_MS = 5 * 60_000;
const JWKS_FETCH_TIMEOUT_MS = 3_000;
const jwksCache = new Map<string, { expires_at: number; keys: crypto.JsonWebKey[] }>();
const jwksForcedRefresh = new Map<string, number>();
let devHsWarningLogged = false;

function oidcPrincipal(claims: OidcClaims, issuer: string, audience: string): AuthenticatedPrincipal | null {
  const now = Date.now() / 1000;
  const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== issuer || !audList.includes(audience)) return null;
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || now >= claims.exp) return null;
  if (claims.nbf !== undefined &&
    (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || now < claims.nbf)) return null;
  if (typeof claims.sub !== "string" || !claims.sub || claims.sub.length > 256) return null;
  const role: Role = claims.role === "admin" || claims.role === "analyst" ? claims.role : "viewer";
  const allowedScopes = new Set<string>(["read:scans", "write:scans", "read:triage", "write:triage", "write:policies", "run:redteam", "admin:keys", "admin:tenant", "*"]);
  const scopes: ApiScope[] = Array.isArray(claims.scopes)
    ? claims.scopes.filter((scope: unknown): scope is ApiScope => typeof scope === "string" && allowedScopes.has(scope))
    : ["read:scans"];
  return {
    username: escapeLogControlChars(claims.sub),
    role,
    tenant_id: escapeLogControlChars(typeof claims.tenant_id === "string" ? claims.tenant_id : "default"),
    scopes,
    auth_method: "oidc",
  };
}

async function getJwks(jwksUrl: string, forceRefresh = false): Promise<crypto.JsonWebKey[]> {
  const cached = jwksCache.get(jwksUrl);
  const now = Date.now();
  if (cached && cached.expires_at > now && !forceRefresh) return cached.keys;
  if (forceRefresh && cached && (jwksForcedRefresh.get(jwksUrl) ?? 0) > now - 30_000) return cached.keys;
  if (forceRefresh) jwksForcedRefresh.set(jwksUrl, now);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), JWKS_FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(jwksUrl, { redirect: "error", signal: controller.signal, headers: { accept: "application/json" } });
    if (!response.ok) {
      jwksCache.set(jwksUrl, { expires_at: Date.now() + 15_000, keys: [] });
      return [];
    }
    const contentLength = Number(response.headers.get("content-length") || "0");
    if (contentLength > 1_048_576 || !response.body) return [];
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 1_048_576) {
        await reader.cancel();
        return [];
      }
      chunks.push(value);
    }
    const body = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString("utf8");
    const parsed = JSON.parse(body) as { keys?: unknown };
    if (!Array.isArray(parsed.keys) || parsed.keys.length > 100) return [];
    const keys = parsed.keys.filter((key): key is crypto.JsonWebKey => {
      if (!key || typeof key !== "object") return false;
      const candidate = key as crypto.JsonWebKey;
      const keyOps = (candidate as crypto.JsonWebKey & { key_ops?: unknown }).key_ops;
      return candidate.kty === "RSA" && typeof candidate.kid === "string" && candidate.kid.length <= 128 &&
        typeof candidate.n === "string" && Buffer.from(candidate.n, "base64url").length >= 256 &&
        (!candidate.use || candidate.use === "sig") && (!candidate.alg || candidate.alg === "RS256") &&
        (keyOps === undefined || (Array.isArray(keyOps) && keyOps.includes("verify")));
    });
    jwksCache.set(jwksUrl, { expires_at: Date.now() + JWKS_CACHE_TTL_MS, keys });
    return keys;
  } catch {
    jwksCache.set(jwksUrl, { expires_at: Date.now() + 15_000, keys: [] });
    return [];
  } finally {
    clearTimeout(timer);
  }
}

function verifyDevHs256(token: string, issuer: string, audience: string, secret: string): AuthenticatedPrincipal | null {
  if (process.env.NODE_ENV !== "development" || process.env.KLYRO_OIDC_ALLOW_HS256_DEV !== "1") return null;
  if (!devHsWarningLogged) {
    console.warn("WARNING: development-only HS256 OIDC verification is enabled; never use this mode in production.");
    devHsWarningLogged = true;
  }
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as { alg?: string };
    if (header.alg !== "HS256") return null;
    const expected = crypto.createHmac("sha256", secret).update(`${parts[0]}.${parts[1]}`).digest();
    const supplied = Buffer.from(parts[2], "base64url");
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return null;
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as OidcClaims;
    return oidcPrincipal(claims, issuer, audience);
  } catch {
    return null;
  }
}

/** OIDC verifier: production accepts only RS256 with a matching, cached JWKS key. */
export async function verifyOidcBearerToken(token: string): Promise<AuthenticatedPrincipal | null> {
  if (token.length > 16_384) return null;
  const issuer = process.env.KLYRO_OIDC_ISSUER?.trim();
  const audience = process.env.KLYRO_OIDC_AUDIENCE?.trim();
  if (!issuer || !audience) return null;
  const hsSecret = process.env.KLYRO_OIDC_HS256_SECRET?.trim();
  if (hsSecret && process.env.NODE_ENV === "development" && process.env.KLYRO_OIDC_ALLOW_HS256_DEV === "1") {
    return verifyDevHs256(token, issuer, audience, hsSecret);
  }
  const jwksUrl = process.env.KLYRO_OIDC_JWKS_URL?.trim();
  if (!jwksUrl) return null;
  try {
    const url = new URL(jwksUrl);
    const testLoopback = process.env.NODE_ENV === "test" && ["127.0.0.1", "::1", "localhost"].includes(url.hostname);
    if (url.protocol !== "https:" && !testLoopback) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as {
      alg?: string; kid?: string; crit?: unknown; jku?: unknown; x5u?: unknown;
    };
    if (header.alg !== "RS256" || typeof header.kid !== "string" || header.kid.length > 128 ||
      header.crit !== undefined || header.jku !== undefined || header.x5u !== undefined) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as OidcClaims;
    const verifyWith = (keys: crypto.JsonWebKey[]) => {
      const jwk = keys.find((key) => key.kid === header.kid && key.alg !== "HS256");
      if (!jwk) return { matched_key: false, principal: null };
      const publicKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
      const valid = crypto.verify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), publicKey, Buffer.from(parts[2], "base64url"));
      return { matched_key: true, principal: valid ? oidcPrincipal(payload, issuer, audience) : null };
    };
    const keys = await getJwks(url.toString());
    let result = verifyWith(keys);
    if (!result.matched_key) {
      const refreshed = await getJwks(url.toString(), true);
      result = verifyWith(refreshed);
    }
    return result.principal;
  } catch {
    return null;
  }
}

export function createScopedApiKey(
  db: DatabaseSync,
  input: {
    tenant_id: string;
    name: string;
    role: Role;
    scopes: ApiScope[];
    created_by: string;
    expires_in_days?: number;
  },
): { api_key_plaintext: string; summary: ApiKeySummary } {
  const keyId = `AK-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const prefix = `wdn_${crypto.randomBytes(4).toString("hex")}`;
  const secretPart = crypto.randomBytes(24).toString("base64url");
  const plaintext = `${prefix}.${secretPart}`;
  const salt = crypto.randomBytes(16).toString("hex");
  const keyHash = crypto.scryptSync(plaintext, salt, 64).toString("hex");
  const now = new Date().toISOString();
  const expiresAt =
    input.expires_in_days && input.expires_in_days > 0
      ? new Date(Date.now() + input.expires_in_days * 86_400_000).toISOString()
      : null;

  db.prepare(
    `INSERT INTO api_keys (key_id, tenant_id, name, prefix, salt, key_hash, role, scopes_json, created_by, created_at, expires_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
  ).run(
    keyId,
    input.tenant_id,
    escapeLogControlChars(input.name.trim()),
    prefix,
    salt,
    keyHash,
    input.role,
    JSON.stringify(input.scopes),
    input.created_by,
    now,
    expiresAt,
  );

  return {
    api_key_plaintext: plaintext,
    summary: {
      key_id: keyId,
      tenant_id: input.tenant_id,
      name: escapeLogControlChars(input.name.trim()),
      prefix,
      role: input.role,
      scopes: input.scopes,
      created_by: input.created_by,
      created_at: now,
      expires_at: expiresAt,
      revoked_at: null,
      active: true,
    },
  };
}

export function verifyScopedApiKey(db: DatabaseSync, rawKey: string): AuthenticatedPrincipal | null {
  const dot = rawKey.indexOf(".");
  if (dot <= 0) return null;
  const prefix = rawKey.slice(0, dot);
  const rows = db
    .prepare("SELECT * FROM api_keys WHERE prefix = ? AND revoked_at IS NULL")
    .all(prefix) as Array<{
    key_id: string;
    tenant_id: string;
    salt: string;
    key_hash: string;
    role: Role;
    scopes_json: string;
    name: string;
    expires_at: string | null;
  }>;

  for (const row of rows) {
    if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) continue;
    const candidate = crypto.scryptSync(rawKey, row.salt, 64);
    const stored = Buffer.from(row.key_hash, "hex");
    if (candidate.length === stored.length && crypto.timingSafeEqual(candidate, stored)) {
      return {
        username: `key:${row.name}`,
        role: row.role,
        tenant_id: row.tenant_id,
        scopes: JSON.parse(row.scopes_json) as ApiScope[],
        auth_method: "api_key",
        key_id: row.key_id,
      };
    }
  }
  return null;
}

export function listApiKeys(db: DatabaseSync, tenantId: string): ApiKeySummary[] {
  const rows = db
    .prepare("SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC")
    .all(tenantId) as Array<{
    key_id: string;
    tenant_id: string;
    name: string;
    prefix: string;
    role: Role;
    scopes_json: string;
    created_by: string;
    created_at: string;
    expires_at: string | null;
    revoked_at: string | null;
  }>;

  const now = Date.now();
  return rows.map((r) => ({
    key_id: r.key_id,
    tenant_id: r.tenant_id,
    name: r.name,
    prefix: r.prefix,
    role: r.role,
    scopes: JSON.parse(r.scopes_json) as ApiScope[],
    created_by: r.created_by,
    created_at: r.created_at,
    expires_at: r.expires_at,
    revoked_at: r.revoked_at,
    active: !r.revoked_at && (!r.expires_at || Date.parse(r.expires_at) > now),
  }));
}

export function revokeApiKey(db: DatabaseSync, tenantId: string, keyId: string): boolean {
  const res = db
    .prepare("UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND key_id = ? AND revoked_at IS NULL")
    .run(new Date().toISOString(), tenantId, keyId);
  return Number(res.changes || 0) > 0;
}

export async function resolveRequestPrincipal(
  db: DatabaseSync,
  req: express.Request,
  sessionSecret: Buffer,
): Promise<AuthenticatedPrincipal> {
  const authHeader = req.headers.authorization;
  const apiKeyHeader = req.headers["x-api-key"];
  const envKey = (process.env.KLYRO_API_KEY || process.env.WARDEN_API_KEY)?.trim();
  const tenantOverride =
    typeof req.headers["x-warden-tenant"] === "string" && /^[a-zA-Z0-9_-]{1,48}$/.test(req.headers["x-warden-tenant"])
      ? req.headers["x-warden-tenant"]
      : "default";

  // 1. Check x-api-key header (env key or DB scoped API key)
  if (typeof apiKeyHeader === "string" && apiKeyHeader.trim()) {
    const raw = apiKeyHeader.trim();
    if (envKey && raw.length === envKey.length && crypto.timingSafeEqual(Buffer.from(raw), Buffer.from(envKey))) {
      return {
        username: "env-api-admin",
        role: "admin",
        tenant_id: tenantOverride,
        scopes: ["*"],
        auth_method: "env_key",
      };
    }
    const scoped = verifyScopedApiKey(db, raw);
    if (scoped) return scoped;
  }

  // 2. Check Authorization: Bearer ...
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    const tok = authHeader.slice(7).trim();
    if (envKey && tok.length === envKey.length && crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(envKey))) {
      return {
        username: "env-api-admin",
        role: "admin",
        tenant_id: tenantOverride,
        scopes: ["*"],
        auth_method: "env_key",
      };
    }
    const scoped = verifyScopedApiKey(db, tok);
    if (scoped) return scoped;

    const session = verifySessionToken(tok, sessionSecret);
    if (session) return session;

    const oidc = await verifyOidcBearerToken(tok);
    if (oidc) return oidc;
  }

  // Explicit credentials retain their identity and never silently elevate on failure.
  const localAdmin=!authHeader&&!apiKeyHeader?localAdminPrincipal(req):null;
  if(localAdmin)return localAdmin;
  return {
    username: "anonymous-viewer",
    role: "viewer",
    tenant_id: "default",
    scopes: ["read:scans"],
    auth_method: "anonymous",
  };
}

export function principalHasAccess(
  p: AuthenticatedPrincipal,
  minRole: Role,
  requiredScope?: ApiScope,
): boolean {
  if(p.auth_method==="anonymous")return false;
  if (ROLE_RANK[p.role] < ROLE_RANK[minRole]) return false;
  if (!requiredScope) return true;
  return p.scopes.includes("*") || p.scopes.includes(requiredScope);
}

/**
 * Security Headers middleware (iframe-compatible: intentionally omits X-Frame-Options: DENY
 * so AI Studio preview iframe works seamlessly while hardening MIME, referrer, permissions, and CSP).
 */
export function securityHeadersMiddleware(
  _req: express.Request,
  res: express.Response,
  next: express.NextFunction,
) {
  const production = process.env.NODE_ENV === "production";
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self'; base-uri 'self'; object-src 'none'; script-src 'self'${production ? "" : " 'unsafe-inline'"}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'${production ? "" : " https: http: ws: wss:"};`,
  );
  next();
}

/**
 * CSRF protection for browser-originated mutations:
 * Rejects cross-origin state-changing requests unless carrying an explicit API credential
 * (Authorization / x-api-key) or matching Origin/Host.
 */
export function csrfProtectionMiddleware(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
) {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") {
    next();
    return;
  }
  const hasExplicitAuth = Boolean(req.headers.authorization || req.headers["x-api-key"]);
  if (hasExplicitAuth) {
    next();
    return;
  }
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host) {
        res.status(403).json({
          error: scrubSecrets(`CSRF protection blocked cross-origin mutation from '${originHost}'`),
        });
        return;
      }
    } catch {
      res.status(403).json({ error: "Invalid Origin header" });
      return;
    }
  }
  next();
}
