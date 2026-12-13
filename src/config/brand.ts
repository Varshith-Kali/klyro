import brandJson from "../../config/brand.json";

/**
 * Single Configurable Brand Source for Klyro UI
 *
 * Changing `config/brand.json` (or setting VITE_BRAND_NAME / VITE_BRAND_SUBTITLE /
 * VITE_BRAND_LOGO_URL) updates every screen, header, title, and report consistently.
 * Zero trademarked third-party logos are shipped.
 */

const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env || {};

export interface BrandConfig {
  name: string;
  slug: string;
  subtitle: string;
  version: string;
  logoUrl: string | null;
  monogram: string;
  modules: typeof brandJson.modules;
  palette: typeof brandJson.palette;
}

const resolvedName = (env.VITE_BRAND_NAME || brandJson.name || "Klyro").trim();

export const BRAND: BrandConfig = {
  name: resolvedName,
  slug: brandJson.slug || resolvedName.toLowerCase(),
  subtitle: (env.VITE_BRAND_SUBTITLE || brandJson.tagline || "AI Security Platform").trim(),
  version: brandJson.version || "2.1.0",
  logoUrl: env.VITE_BRAND_LOGO_URL?.trim() || brandJson.logoUrl || null,
  monogram: (resolvedName[0] || "K").toUpperCase(),
  modules: brandJson.modules,
  palette: brandJson.palette,
};
