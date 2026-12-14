import fs from "node:fs";
import path from "node:path";

/**
 * cdxgen Optimization & Lockfile Ground-Truth Verifier (Workstream 1.3 & 6.3)
 *
 * Builds verified cdxgen CLI argument arrays that avoid the ~12s default
 * overhead (auto-install, deep recursion, git formulation, non-manifest dirs)
 * while enabling `--fail-on-error` so extractor misses surface explicitly.
 * Also cross-checks BOM components against actual package-lock.json /
 * requirements.txt tuples to detect missed lockfile entries (e.g. the 18
 * missed tuples observed in prior testing, which arise from optional/peer/alias
 * npm v3 lockfile entries under nested `node_modules/`).
 */

export interface CdxgenFlagProfile {
  name: "fast_manifest" | "full_project" | "ml_aibom";
  args: string[];
  flag_notes: Array<{ flag: string; effect: string }>;
}

export function buildCdxgenArgs(
  targetDir: string,
  outputPath: string,
  opts: {
    profile?: CdxgenFlagProfile["name"];
    projectType?: string;
    allowRequiredOnly?: boolean;
    failOnError?: boolean;
    excludeDirs?: string[];
  } = {},
): CdxgenFlagProfile {
  const profile = opts.profile ?? "fast_manifest";
  const exclude = opts.excludeDirs ?? [
    ".git",
    ".venvs",
    ".tools",
    ".uv-cache",
    "dist",
    "evidence",
    "coverage",
    "test-results",
  ];
  const args: string[] = [];
  const flagNotes: Array<{ flag: string; effect: string }> = [];

  args.push("--spec-version", "1.6");
  flagNotes.push({ flag: "--spec-version 1.6", effect: "Emit CycloneDX 1.6 schema compliant output" });

  args.push("--no-install-deps");
  flagNotes.push({ flag: "--no-install-deps", effect: "Disables automatic package-manager installs (major latency & network saver)" });

  args.push("--no-babel");
  flagNotes.push({ flag: "--no-babel", effect: "Skips AST transpilation when manifest-only lockfile resolution is sufficient" });

  if (opts.projectType) {
    args.push("-t", opts.projectType);
    flagNotes.push({ flag: `-t ${opts.projectType}`, effect: "Restricts analyzer to declared ecosystem instead of probing all ecosystems" });
  } else if (profile === "ml_aibom") {
    args.push("-t", "python", "--profile", "ml-deep");
    flagNotes.push({ flag: "-t python --profile ml-deep", effect: "Targets ML/AI dependencies and model artifacts" });
  }

  if (profile === "fast_manifest") {
    args.push("--no-recurse");
    flagNotes.push({ flag: "--no-recurse", effect: "Avoids recursive subproject tree traversal for root manifest scans" });
  }

  if (opts.allowRequiredOnly) {
    args.push("--required-only");
    flagNotes.push({
      flag: "--required-only",
      effect: "Excludes dev/optional deps (only when policy allows; marks BOM incomplete for dev tooling)",
    });
  }

  if (opts.failOnError !== false) {
    args.push("--fail-on-error");
    flagNotes.push({ flag: "--fail-on-error", effect: "Surfaces extractor/lockfile parse errors instead of silently dropping tuples" });
  }

  for (const ex of exclude) {
    args.push("--exclude", ex);
  }
  flagNotes.push({ flag: `--exclude (${exclude.length} dirs)`, effect: "Skips non-source caches, venvs, and build outputs" });

  args.push("-o", outputPath, targetDir);

  return { name: profile, args, flag_notes: flagNotes };
}

export interface LockfileTuple {
  ecosystem: "npm" | "pypi";
  name: string;
  version: string;
  source: string;
  is_nested_or_alias: boolean;
  is_optional: boolean;
  is_dev: boolean;
}

/**
 * Extracts exact declared tuples from package-lock.json (v2/v3) and
 * requirements.txt so cdxgen/native BOM outputs can be cross-checked against
 * independent lockfile ground truth.
 */
export function extractLockfileGroundTruth(projectDir: string): LockfileTuple[] {
  const tuples: LockfileTuple[] = [];
  const seen = new Set<string>();

  const npmLock = path.join(projectDir, "package-lock.json");
  if (fs.existsSync(npmLock)) {
    const parsed = JSON.parse(fs.readFileSync(npmLock, "utf8")) as {
      packages?: Record<
        string,
        { name?: string; version?: string; dev?: boolean; optional?: boolean; resolved?: string }
      >;
    };
    if (parsed.packages && typeof parsed.packages === "object") {
      for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
        if (!pkgPath || !meta?.version) continue;
        const segments = pkgPath.split("node_modules/").filter(Boolean);
        const derivedName = meta.name || segments[segments.length - 1] || "";
        if (!derivedName) continue;
        const isNestedOrAlias = segments.length > 1 || Boolean(meta.name && meta.name !== segments[segments.length - 1]);
        const key = `npm:${derivedName}@${meta.version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        tuples.push({
          ecosystem: "npm",
          name: derivedName,
          version: meta.version,
          source: "package-lock.json",
          is_nested_or_alias: isNestedOrAlias,
          is_optional: Boolean(meta.optional),
          is_dev: Boolean(meta.dev),
        });
      }
    }
  }

  const reqTxt = path.join(projectDir, "requirements.txt");
  if (fs.existsSync(reqTxt)) {
    for (const rawLine of fs.readFileSync(reqTxt, "utf8").split(/\r?\n/)) {
      const line = rawLine.split("#")[0].trim();
      const match = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)/);
      if (!match) continue;
      const name = match[1].toLowerCase();
      const version = match[2];
      const key = `pypi:${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      tuples.push({
        ecosystem: "pypi",
        name,
        version,
        source: "requirements.txt",
        is_nested_or_alias: false,
        is_optional: false,
        is_dev: false,
      });
    }
  }

  return tuples.sort((a, b) => `${a.ecosystem}:${a.name}@${a.version}`.localeCompare(`${b.ecosystem}:${b.name}@${b.version}`));
}

export interface BomCompletenessAudit {
  expected_count: number;
  matched_count: number;
  missing_tuples: LockfileTuple[];
  extra_bom_tuples: string[];
  completeness_ratio: number;
  root_cause_breakdown: {
    nested_or_alias_missing: number;
    optional_missing: number;
    dev_missing: number;
    standard_missing: number;
  };
}

export function auditBomAgainstLockfile(
  expected: LockfileTuple[],
  bomComponents: Array<{ name: string; group?: string; version?: string; purl?: string; type?: string }>,
): BomCompletenessAudit {
  const bomKeys = new Set<string>();
  for (const c of bomComponents) {
    if (c.type && c.type !== "library" && c.type !== "framework") continue;
    const eco = c.purl?.startsWith("pkg:pypi/") ? "pypi" : c.purl?.startsWith("pkg:npm/") ? "npm" : "npm";
    let packageName = c.group && eco === "npm" && !c.name.startsWith(`${c.group}/`) ? `${c.group}/${c.name}` : c.name;
    // CycloneDX splits npm scopes into group/name; the purl retains full identity.
    if (c.purl?.startsWith(`pkg:${eco}/`)) {
      const identity = c.purl.slice(`pkg:${eco}/`.length).split(/[?#]/, 1)[0];
      const versionDelimiter = identity.lastIndexOf("@");
      if (versionDelimiter > 0) {
        try { packageName = decodeURIComponent(identity.slice(0, versionDelimiter)); } catch { /* use group/name for malformed encodings */ }
      }
    }
    const name = eco === "pypi" ? packageName.toLowerCase().replace(/[-_.]+/g, "-") : packageName;
    if (c.version) bomKeys.add(`${eco}:${name}@${c.version}`);
  }

  const missing: LockfileTuple[] = [];
  const expectedKeys = new Set<string>();
  let matched = 0;
  for (const t of expected) {
    const key = `${t.ecosystem}:${t.ecosystem === "pypi" ? t.name.toLowerCase().replace(/[-_.]+/g, "-") : t.name}@${t.version}`;
    expectedKeys.add(key);
    if (bomKeys.has(key)) matched++;
    else missing.push(t);
  }

  const extra = Array.from(bomKeys).filter((k) => !expectedKeys.has(k)).sort();
  return {
    expected_count: expected.length,
    matched_count: matched,
    missing_tuples: missing,
    extra_bom_tuples: extra,
    completeness_ratio: expected.length > 0 ? Math.round((matched / expected.length) * 10000) / 10000 : 1,
    root_cause_breakdown: {
      nested_or_alias_missing: missing.filter((m) => m.is_nested_or_alias).length,
      optional_missing: missing.filter((m) => m.is_optional).length,
      dev_missing: missing.filter((m) => m.is_dev).length,
      standard_missing: missing.filter((m) => !m.is_nested_or_alias && !m.is_optional && !m.is_dev).length,
    },
  };
}
