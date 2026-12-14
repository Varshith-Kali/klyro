import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { NextFunction, Request, Response } from "express";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface BrandModuleSpec {
  name: string;
  subtitle: string;
  apiPrefix: string;
}

export interface PlatformBrandConfig {
  name: string;
  slug: string;
  tagline: string;
  version: string;
  logoUrl: string | null;
  modules: {
    assay: BrandModuleSpec;
    ledger: BrandModuleSpec;
    crucible: BrandModuleSpec;
    evidence: BrandModuleSpec;
    charter: BrandModuleSpec;
    seal: BrandModuleSpec;
  };
  palette: Record<string, string>;
}

let cachedBrand: PlatformBrandConfig | null = null;

export function getBrandConfig(): PlatformBrandConfig {
  if (cachedBrand) return cachedBrand;
  const rawPath = path.resolve(__dirname, "../config/brand.json");
  const parsed = JSON.parse(fs.readFileSync(rawPath, "utf8")) as PlatformBrandConfig;
  cachedBrand = {
    ...parsed,
    name: (process.env.KLYRO_BRAND_NAME || parsed.name).trim(),
    tagline: (process.env.KLYRO_BRAND_TAGLINE || parsed.tagline).trim(),
    logoUrl: process.env.KLYRO_BRAND_LOGO_URL?.trim() || parsed.logoUrl || null,
  };
  return cachedBrand;
}

/**
 * Resolves a KLYRO_* environment variable first, falling back to documented
 * 1-release compatibility aliases if unset.
 */
export function resolveEnv(
  primaryKey: string,
  legacyKey: string,
  fallback = "",
): { value: string; usedLegacy: boolean; activeKey: string } {
  const klyroKey = primaryKey.startsWith("KLYRO_")
    ? primaryKey
    : primaryKey.replace(/^(AURELION_|WARDEN_)/, "KLYRO_");
  if (process.env[klyroKey] !== undefined && process.env[klyroKey] !== "") {
    return { value: String(process.env[klyroKey]), usedLegacy: false, activeKey: klyroKey };
  }
  if (primaryKey !== klyroKey && process.env[primaryKey] !== undefined && process.env[primaryKey] !== "") {
    return { value: String(process.env[primaryKey]), usedLegacy: true, activeKey: primaryKey };
  }
  if (process.env[legacyKey] !== undefined && process.env[legacyKey] !== "") {
    return { value: String(process.env[legacyKey]), usedLegacy: true, activeKey: legacyKey };
  }
  return { value: fallback, usedLegacy: false, activeKey: klyroKey };
}

/**
 * Canonical Klyro module API prefixes mapped to internal handlers,
 * preserving 1-release backward compatibility for legacy route prefixes.
 */
const CANONICAL_REWRITES: Array<{ from: string; to: string }> = [
  { from: "/api/assay/fixtures", to: "/api/fixtures" },
  { from: "/api/assay/scans", to: "/api/scans" },
  { from: "/api/assay", to: "/api/scans" },
  { from: "/api/ledger/diff", to: "/api/sbom/diff" },
  { from: "/api/ledger", to: "/api/sbom" },
  { from: "/api/crucible/preflight", to: "/api/endpoints/test" },
  { from: "/api/crucible", to: "/api/redteam" },
  { from: "/api/charter/gate/check", to: "/api/gate/check" },
  { from: "/api/charter", to: "/api/policies" },
  { from: "/api/seal/verify", to: "/api/bundles/verify" },
  { from: "/api/seal/keys", to: "/api/keys/signing" },
];

const LEGACY_PREFIXES = [
  "/api/scans",
  "/api/sbom",
  "/api/redteam",
  "/api/policies",
  "/api/bundles",
];

export function brandAliasMiddleware(req: Request, res: Response, next: NextFunction): void {
  const originalUrl = req.url;

  for (const rule of CANONICAL_REWRITES) {
    if (
      originalUrl === rule.from ||
      originalUrl.startsWith(`${rule.from}/`) ||
      originalUrl.startsWith(`${rule.from}?`)
    ) {
      req.url = `${rule.to}${originalUrl.slice(rule.from.length)}`;
      res.setHeader("X-Klyro-Module-Route", rule.from);
      next();
      return;
    }
  }

  for (const legacyPrefix of LEGACY_PREFIXES) {
    if (
      originalUrl === legacyPrefix ||
      originalUrl.startsWith(`${legacyPrefix}/`) ||
      originalUrl.startsWith(`${legacyPrefix}?`)
    ) {
      res.setHeader("Deprecation", "true");
      res.setHeader("X-Klyro-Legacy-Alias", legacyPrefix);
      break;
    }
  }

  next();
}
