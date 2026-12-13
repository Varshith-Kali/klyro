#!/usr/bin/env node
/**
 * Phase 4 — Automated UI Contrast Ratio (WCAG 2.1 AA) & Bundle Size Budget Gate
 *
 * 1. Parses color tokens from `src/index.css` (:root light and .dark) and mathematically
 *    computes exact WCAG 2.1 relative luminance contrast ratios for every text/surface pair.
 *    Fails if any normal-text pair < 4.5:1 or UI/accent pair < 3.0:1.
 * 2. Audits built `dist/assets/` JS & CSS bundle sizes against strict budgets.
 * 3. Verifies zero native `<select>` elements remain in `src/App.tsx` and `src/pages/LatticePage.tsx`.
 */

import fs from "node:fs";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import zlib from "node:zlib";

function hexToRgb(hex) {
  const clean = hex.replace("#", "").trim();
  const full = clean.length === 3 ? clean.split("").map((c) => c + c).join("") : clean;
  const num = parseInt(full, 16);
  return [(num >> 16) & 255, (num >> 8) & 255, num & 255];
}

function relLuminance([r, g, b]) {
  const toLin = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
}

function contrastRatio(hex1, hex2) {
  const l1 = relLuminance(hexToRgb(hex1));
  const l2 = relLuminance(hexToRgb(hex2));
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}

function parseTokens(cssBlock) {
  const tokens = {};
  for (const m of cssBlock.matchAll(/(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{3,6})/g)) {
    tokens[m[1]] = m[2];
  }
  return tokens;
}

function main() {
  const rootDir = process.cwd();
  const css = fs.readFileSync(path.join(rootDir, "src", "index.css"), "utf8");
  const rootMatch = css.match(/:root\s*\{([\s\S]*?)\}/);
  const darkMatch = css.match(/\.dark\s*\{([\s\S]*?)\}/);

  const light = parseTokens(rootMatch?.[1] || "");
  const dark = { ...light, ...parseTokens(darkMatch?.[1] || "") };

  const pairs = [
    // Light mode
    { theme: "light", name: "text-primary on bg-canvas", fg: light["--text-primary"], bg: light["--bg-canvas"], min: 4.5 },
    { theme: "light", name: "text-primary on bg-surface", fg: light["--text-primary"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "text-secondary on bg-surface", fg: light["--text-secondary"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "text-muted on bg-surface", fg: light["--text-muted"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "text-muted on bg-canvas", fg: light["--text-muted"], bg: light["--bg-canvas"], min: 4.5 },
    { theme: "light", name: "white on maroon-700 CTA", fg: "#FFFFFF", bg: light["--maroon-700"], min: 4.5 },
    { theme: "light", name: "maroon-700 on bg-surface", fg: light["--maroon-700"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "gold-text-aa on bg-surface", fg: light["--gold-text-aa"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "sem-success-text on bg-surface", fg: light["--sem-success-text"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "sem-warning-text on bg-surface", fg: light["--sem-warning-text"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "sem-danger-text on bg-surface", fg: light["--sem-danger-text"], bg: light["--bg-surface"], min: 4.5 },
    { theme: "light", name: "sem-info-text on bg-surface", fg: light["--sem-info-text"], bg: light["--bg-surface"], min: 4.5 },
    // Dark mode
    { theme: "dark", name: "text-primary on bg-canvas", fg: dark["--text-primary"], bg: dark["--bg-canvas"], min: 4.5 },
    { theme: "dark", name: "text-primary on bg-surface", fg: dark["--text-primary"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "text-secondary on bg-surface", fg: dark["--text-secondary"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "text-muted on bg-surface", fg: dark["--text-muted"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "white on maroon-700 CTA", fg: "#FFFFFF", bg: dark["--maroon-700"], min: 4.5 },
    { theme: "dark", name: "gold-text-aa on bg-surface", fg: dark["--gold-text-aa"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "sem-success-text on bg-surface", fg: dark["--sem-success-text"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "sem-warning-text on bg-surface", fg: dark["--sem-warning-text"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "sem-danger-text on bg-surface", fg: dark["--sem-danger-text"], bg: dark["--bg-surface"], min: 4.5 },
    { theme: "dark", name: "sem-info-text on bg-surface", fg: dark["--sem-info-text"], bg: dark["--bg-surface"], min: 4.5 },
  ];

  const contrastResults = pairs.map((p) => {
    const ratio = contrastRatio(p.fg, p.bg);
    return { ...p, ratio, passed: ratio >= p.min };
  });

  // Check native <select> absence across ALL .tsx files in src/ (stripping comments)
  const tsxFiles = [];
  function walkSrc(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === "tests") continue;
        walkSrc(full);
      } else if (ent.name.endsWith(".tsx")) {
        tsxFiles.push(path.relative(rootDir, full).replace(/\\/g, "/"));
      }
    }
  }
  walkSrc(path.join(rootDir, "src"));
  const nativeSelectChecks = tsxFiles.sort().map((rel) => {
    const raw = fs.readFileSync(path.join(rootDir, rel), "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    const count = (stripped.match(/<select\b/g) || []).length;
    return { file: rel, native_select_count: count, passed: count === 0 };
  });

  // Bundle budget check (if dist/assets exists)
  const assetsDir = path.join(rootDir, "dist", "assets");
  let bundle = { checked: false, js_raw_bytes: 0, js_gzip_bytes: 0, css_raw_bytes: 0, css_gzip_bytes: 0, budget_ok: true };
  if (fs.existsSync(assetsDir)) {
    let jsRaw = 0;
    let jsGzip = 0;
    let cssRaw = 0;
    let cssGzip = 0;
    for (const f of fs.readdirSync(assetsDir)) {
      const buf = fs.readFileSync(path.join(assetsDir, f));
      const gz = zlib.gzipSync(buf).length;
      if (f.endsWith(".js")) {
        jsRaw += buf.length;
        jsGzip += gz;
      } else if (f.endsWith(".css")) {
        cssRaw += buf.length;
        cssGzip += gz;
      }
    }
    bundle = {
      checked: true,
      js_raw_bytes: jsRaw,
      js_gzip_bytes: jsGzip,
      css_raw_bytes: cssRaw,
      css_gzip_bytes: cssGzip,
      js_gzip_budget_bytes: 200 * 1024,
      css_gzip_budget_bytes: 30 * 1024,
      budget_ok: jsGzip <= 200 * 1024 && cssGzip <= 30 * 1024,
    };
  }

  const allContrastPassed = contrastResults.every((r) => r.passed);
  const allSelectPassed = nativeSelectChecks.every((r) => r.passed);
  const passed = allContrastPassed && allSelectPassed && bundle.budget_ok;

  const report = {
    run_location: getRunLocation(),
    data_label: "REAL_TOOL",
    checked_at: new Date().toISOString(),
    contrast_pairs_checked: contrastResults.length,
    contrast_min_ratio: Math.min(...contrastResults.map((r) => r.ratio)),
    contrast_passed: allContrastPassed,
    native_select_checks: nativeSelectChecks,
    bundle,
    passed,
    contrast_results: contrastResults,
  };

  const outDir = getEvidenceOutputDirectory(rootDir);
  fs.writeFileSync(path.join(outDir, "ui-quality.json"), JSON.stringify(report, null, 2), "utf8");
  console.log(JSON.stringify(report, null, 2));
  if (!passed) process.exit(1);
}

main();
