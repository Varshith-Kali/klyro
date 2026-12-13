import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { load as loadYaml } from "js-yaml";
import { sha256Hex, WARDEN_VERSION, type Severity } from "./scanner.ts";

function parseJsonWithTrailingCommas(text: string): unknown {
  let normalized = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      normalized += c;
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
      normalized += c;
      continue;
    }
    if (c === ",") {
      let lookahead = i + 1;
      while (/\s/.test(text[lookahead] || "")) lookahead++;
      if (text[lookahead] === "}" || text[lookahead] === "]") continue;
    }
    normalized += c;
  }
  return JSON.parse(normalized) as unknown;
}

export interface AibomComponent {
  "bom-ref": string;
  type: "library" | "machine-learning-model" | "data" | "container" | "application";
  name: string;
  version: string;
  purl?: string;
  licenses: Array<{ license: { id: string } }>;
  hashes: Array<{ alg: "SHA-256"; content: string }>;
  properties: Array<{ name: string; value: string }>;
}

export interface AibomDependencyEdge {
  ref: string;
  dependsOn: string[];
}

export interface AibomVulnerability {
  id: string;
  source: { name: string; url: string };
  ratings: Array<{ severity: Severity }>;
  affects: Array<{ ref: string }>;
  description: string;
}

export interface ModelCardCompleteness {
  present: boolean;
  score: number; // 0..100
  language_hint: string;
  fields_present: string[];
  fields_missing: string[];
  extracted_models: string[];
  extracted_datasets: string[];
  extracted_license: string | null;
}

export interface CycloneDx16MlBom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: Array<{ type: string; name: string; version: string }> };
    component: { type: string; name: string; version: string };
  };
  components: AibomComponent[];
  dependencies: AibomDependencyEdge[];
  vulnerabilities: AibomVulnerability[];
  properties: Array<{ name: string; value: string }>;
}

export interface AibomProjectBomSupplement {
  model_card_assessment: ModelCardCompleteness;
  osv_cache_status: {
    mode: "offline_bundled_cache";
    updated_at: string;
    advisory_count: number;
    stale_after_days: number;
  };
  warnings: string[];
}

export function readAibomProjectBomSupplement(bom: CycloneDx16MlBom): AibomProjectBomSupplement {
  const values = new Map(bom.properties.map(({ name, value }) => [name, value]));
  return {
    model_card_assessment: JSON.parse(values.get("aibom:model_card_assessment") || "{}") as ModelCardCompleteness,
    osv_cache_status: JSON.parse(values.get("aibom:osv_cache_status") || "{}") as AibomProjectBomSupplement["osv_cache_status"],
    warnings: bom.properties.filter((property) => property.name === "aibom:warning").map((property) => property.value),
  };
}

interface OfflineOsvAdvisory {
  id: string;
  ecosystem: "pypi" | "npm";
  pkg: string;
  fixed_version: string;
  severity: Severity;
  summary: string;
}

const OFFLINE_OSV_UPDATED_AT = "2026-04-01T00:00:00Z";
const OFFLINE_OSV_ADVISORIES: OfflineOsvAdvisory[] = [
  { id: "GHSA-47fc-xwq8-3vg6", ecosystem: "pypi", pkg: "torch", fixed_version: "1.13.1", severity: "critical", summary: "CVE-2022-45907 PyTorch torch.jit.annotations.parse_type_line command injection" },
  { id: "GHSA-37mw-44qp-f5jm", ecosystem: "pypi", pkg: "transformers", fixed_version: "4.36.0", severity: "high", summary: "CVE-2023-6730 Hugging Face Transformers deserialization of untrusted data" },
  { id: "GHSA-2qmj-7962-cjq8", ecosystem: "pypi", pkg: "langchain", fixed_version: "0.0.329", severity: "critical", summary: "CVE-2023-36258 LangChain arbitrary code execution" },
  { id: "GHSA-8q59-q68h-6hv4", ecosystem: "pypi", pkg: "pyyaml", fixed_version: "5.4.0", severity: "critical", summary: "CVE-2020-14343 PyYAML arbitrary code execution via full_load" },
  { id: "GHSA-j7hp-h8jx-5ppr", ecosystem: "pypi", pkg: "pillow", fixed_version: "10.0.1", severity: "high", summary: "CVE-2023-44271 Pillow uncontrolled resource consumption / DoS" },
  { id: "GHSA-h75v-3vvj-5mfj", ecosystem: "pypi", pkg: "jinja2", fixed_version: "3.1.4", severity: "medium", summary: "CVE-2024-34064 Jinja2 xmlattr XSS / template escape" },
  { id: "GHSA-g4mx-q9vg-27p4", ecosystem: "pypi", pkg: "urllib3", fixed_version: "2.0.7", severity: "medium", summary: "CVE-2023-45803 urllib3 request body/header leakage on HTTP 303 redirect" },
  { id: "GHSA-9wx4-h78v-vm56", ecosystem: "pypi", pkg: "requests", fixed_version: "2.32.0", severity: "medium", summary: "CVE-2024-35195 Requests Session verify=False reuse across same-host requests" },
  { id: "GHSA-35jh-r3h4-6jhm", ecosystem: "npm", pkg: "lodash", fixed_version: "4.17.21", severity: "high", summary: "CVE-2021-23337 Lodash command injection in template" },
  { id: "GHSA-wf5p-g6vw-rhxx", ecosystem: "npm", pkg: "axios", fixed_version: "1.6.0", severity: "high", summary: "CVE-2023-45857 Axios XSRF-TOKEN exposure" },
  { id: "GHSA-rv95-896h-c2vc", ecosystem: "npm", pkg: "express", fixed_version: "4.19.2", severity: "medium", summary: "CVE-2024-29041 Express open redirect" },
  { id: "GHSA-c2qf-rxjj-qqgw", ecosystem: "npm", pkg: "semver", fixed_version: "7.5.2", severity: "medium", summary: "CVE-2022-25883 semver ReDoS" },
];

function sha256File(filePath: string): string {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  try {
    let read: number;
    while ((read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

export function compareSemver(a: string, b: string): number {
  const parse = (v: string) => {
    const clean = v.replace(/^[^0-9]*/, "").split(/[-+]/)[0] || "0";
    const parts = clean.split(".").map((n) => Number.parseInt(n, 10) || 0);
    return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
  };
  const [a0, a1, a2] = parse(a);
  const [b0, b1, b2] = parse(b);
  if (a0 !== b0) return a0 - b0;
  if (a1 !== b1) return a1 - b1;
  return a2 - b2;
}

function normalizePkgName(name: string): string {
  return name.trim().toLowerCase().replace(/_/g, "-");
}

function makeBomRef(ecosystem: string, name: string, version: string): string {
  return `${ecosystem}:${name}@${version}`;
}

export function matchOfflineOsv(components: AibomComponent[]): AibomVulnerability[] {
  const vulns: AibomVulnerability[] = [];
  for (const c of components) {
    if (!c.purl || !c.version || c.version === "unpinned" || c.version === "unknown" || c.version.startsWith("git+")) {
      continue;
    }
    const eco = c.purl.startsWith("pkg:pypi/") ? "pypi" : c.purl.startsWith("pkg:npm/") ? "npm" : null;
    if (!eco) continue;
    const norm = normalizePkgName(c.name);
    for (const adv of OFFLINE_OSV_ADVISORIES) {
      if (adv.ecosystem === eco && adv.pkg === norm) {
        if (compareSemver(c.version, adv.fixed_version) < 0) {
          vulns.push({
            id: adv.id,
            source: { name: "OSV-Offline", url: `https://osv.dev/vulnerability/${adv.id}` },
            ratings: [{ severity: adv.severity }],
            affects: [{ ref: c["bom-ref"] }],
            description: `${adv.summary} (installed ${c.version}, fixed in >= ${adv.fixed_version})`,
          });
        }
      }
    }
  }
  vulns.sort((a, b) => a.id.localeCompare(b.id) || a.affects[0].ref.localeCompare(b.affects[0].ref));
  return vulns;
}

export function assessModelCard(readmeText: string | null): ModelCardCompleteness {
  if (!readmeText || readmeText.trim().length === 0) {
    return {
      present: false,
      score: 0,
      language_hint: "none",
      fields_present: [],
      fields_missing: ["model_identity", "license", "datasets", "intended_use", "limitations", "eval_metrics", "revision_or_hash"],
      extracted_models: [],
      extracted_datasets: [],
      extracted_license: null,
    };
  }

  let frontmatter: Record<string, unknown> = {};
  const fmMatch = readmeText.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (fmMatch) {
    try {
      const parsed = loadYaml(fmMatch[1]);
      if (parsed && typeof parsed === "object") {
        frontmatter = parsed as Record<string, unknown>;
      }
    } catch {
      // Malformed YAML frontmatter handled gracefully
    }
  }

  const lower = readmeText.toLowerCase();
  const hasNonAscii = /[^\u0000-\u007F]/.test(readmeText);
  const languageHint = typeof frontmatter.language === "string"
    ? frontmatter.language
    : Array.isArray(frontmatter.language)
      ? String(frontmatter.language[0] || "en")
      : hasNonAscii
        ? "multilingual"
        : "en";

  const extractedModels: string[] = [];
  if (typeof frontmatter.base_model === "string") extractedModels.push(frontmatter.base_model);
  else if (Array.isArray(frontmatter.base_model)) {
    for (const m of frontmatter.base_model) if (typeof m === "string") extractedModels.push(m);
  }

  const extractedDatasets: string[] = [];
  if (typeof frontmatter.datasets === "string") extractedDatasets.push(frontmatter.datasets);
  else if (Array.isArray(frontmatter.datasets)) {
    for (const d of frontmatter.datasets) if (typeof d === "string") extractedDatasets.push(d);
  }

  const extractedLicense =
    typeof frontmatter.license === "string"
      ? frontmatter.license
      : (readmeText.match(/license\s*[:=]\s*([a-z0-9.\-]+)/i)?.[1] ?? null);

  const checks: Array<[string, boolean, number]> = [
    ["model_identity", Boolean(frontmatter.base_model || /^#\s+\S+/m.test(readmeText)), 15],
    ["license", Boolean(extractedLicense), 20],
    ["datasets", extractedDatasets.length > 0 || /training data|dataset/i.test(lower), 15],
    ["intended_use", /intended use|usage|use case|uso previsto|利用目的|使用目的/i.test(readmeText), 15],
    ["limitations", /limitation|bias|risk|out-of-scope|制限|limitaciones/i.test(readmeText), 15],
    ["eval_metrics", Boolean(frontmatter["model-index"]) || /evaluation|benchmark|perplexity|accuracy|f1|mmlu/i.test(lower), 10],
    ["revision_or_hash", Boolean(frontmatter.revision || /[0-9a-f]{40}|sha256:[0-9a-f]{16,}/i.test(readmeText)), 10],
  ];

  const fieldsPresent: string[] = [];
  const fieldsMissing: string[] = [];
  let score = 0;
  for (const [field, ok, pts] of checks) {
    if (ok) {
      fieldsPresent.push(field);
      score += pts;
    } else {
      fieldsMissing.push(field);
    }
  }

  return {
    present: true,
    score,
    language_hint: languageHint,
    fields_present: fieldsPresent,
    fields_missing: fieldsMissing,
    extracted_models: Array.from(new Set(extractedModels)).sort(),
    extracted_datasets: Array.from(new Set(extractedDatasets)).sort(),
    extracted_license: extractedLicense,
  };
}

export function generateProjectMlBom(
  projectDir: string,
  options: { projectName?: string; projectVersion?: string; deterministicTimestamp?: string } = {},
): CycloneDx16MlBom {
  const projectName = options.projectName || path.basename(projectDir);
  let projectVersion = options.projectVersion;
  if (!projectVersion) {
    try {
      const manifest = JSON.parse(fs.readFileSync(path.join(projectDir, "package.json"), "utf8")) as { version?: string };
      projectVersion = manifest.version;
    } catch {
      // Non-Node projects can provide projectVersion explicitly.
    }
  }
  projectVersion ||= "0.0.0";
  const compMap = new Map<string, AibomComponent>();
  const edgeMap = new Map<string, Set<string>>();
  const warnings: string[] = [];
  const seenVersionConflicts = new Map<string, Set<string>>();

  const addComponent = (comp: AibomComponent) => {
    const key = comp["bom-ref"];
    if (!compMap.has(key)) {
      compMap.set(key, comp);
    }
    if (comp.type === "library") {
      const k = `${comp.purl?.split("/")[0] || "lib"}:${normalizePkgName(comp.name)}`;
      const vs = seenVersionConflicts.get(k) || new Set<string>();
      vs.add(comp.version);
      seenVersionConflicts.set(k, vs);
    }
  };

  const addEdge = (fromRef: string, toRef: string) => {
    const set = edgeMap.get(fromRef) || new Set<string>();
    set.add(toRef);
    edgeMap.set(fromRef, set);
  };

  const rootRef = `app:${projectName}@${projectVersion}`;
  const allFiles: string[] = [];
  const skippedFiles: string[] = [];

  const walk = (dir: string, depth = 0) => {
    if (depth > 4) return;
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (["node_modules", ".git", "__pycache__", ".venv", "venv", ".venvs", ".uv-cache", ".cache", "hf-cache", ".pytest_cache", ".next", "dist", "build"].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) walk(full, depth + 1);
      else allFiles.push(full);
    }
  };
  walk(projectDir);
  allFiles.sort();

  let readmeContent: string | null = null;
  let hasLockfile = false;

  for (const fullPath of allFiles) {
    const rel = path.relative(projectDir, fullPath).replace(/\\/g, "/");
    const base = path.basename(fullPath).toLowerCase();

    // Skip pure binary blobs from text parsing, but record model weights as ML components
    if (/\.(safetensors|gguf|onnx|pt|pth|pkl|bin|h5|keras)$/.test(base)) {
      const hash = sha256File(fullPath);
      const ref = `model:${rel}@sha256:${hash.slice(0, 12)}`;
      addComponent({
        "bom-ref": ref,
        type: "machine-learning-model",
        name: path.basename(fullPath),
        version: `sha256:${hash.slice(0, 12)}`,
        licenses: [],
        hashes: [{ alg: "SHA-256", content: hash }],
        properties: [{ name: "aibom:source_file", value: rel }],
      });
      addEdge(rootRef, ref);
      continue;
    }

    let rawText: string;
    try {
      if (fs.statSync(fullPath).size > 2 * 1024 * 1024) {
        skippedFiles.push(rel);
        continue;
      }
      rawText = fs.readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }

    if (base === "readme.md" && !rel.includes("/")) {
      readmeContent = rawText;
    }

    // 1. requirements.txt
    if (base === "requirements.txt" || base.endsWith("-requirements.txt")) {
      hasLockfile = true;
      for (const rawLine of rawText.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, "").trim();
        if (!line) continue;
        if (line.startsWith("--index-url") || line.startsWith("--extra-index-url")) {
          warnings.push(`private_or_custom_index:${line.split(/\s+/)[1] || "unknown"}`);
          continue;
        }
        if (line.startsWith("-")) continue;

        // git+https://...#egg=pkg or pkg @ git+https://...
        const gitDirect = line.match(/^([A-Za-z0-9._-]+)\s*@\s*(git\+https?:\/\/\S+)/i);
        const gitBare = line.match(/^(git\+https?:\/\/\S+?)(?:#egg=([A-Za-z0-9._-]+))?$/i);
        if (gitDirect || gitBare) {
          const name = normalizePkgName((gitDirect ? gitDirect[1] : gitBare?.[2]) || "git-dependency");
          const url = gitDirect ? gitDirect[2] : gitBare![1];
          const ref = makeBomRef("pypi", name, url);
          addComponent({
            "bom-ref": ref,
            type: "library",
            name,
            version: url,
            purl: `pkg:pypi/${name}`,
            licenses: [],
            hashes: [],
            properties: [{ name: "aibom:source_file", value: rel }, { name: "aibom:git_dependency", value: "true" }],
          });
          addEdge(rootRef, ref);
          continue;
        }

        const m = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+))?/);
        if (m) {
          const name = normalizePkgName(m[1]);
          const op = m[2] || "";
          const ver = m[3] ? (op === "==" ? m[3] : `${op}${m[3]}`) : "unpinned";
          const ref = makeBomRef("pypi", name, ver);
          addComponent({
            "bom-ref": ref,
            type: "library",
            name,
            version: ver,
            purl: `pkg:pypi/${name}${op === "==" ? `@${m[3]}` : ""}`,
            licenses: [],
            hashes: [],
            properties: [
              { name: "aibom:source_file", value: rel },
              { name: "aibom:pinned", value: String(op === "==") },
            ],
          });
          addEdge(rootRef, ref);
        }
      }
    }

    // 2. poetry.lock / uv.lock (TOML [[package]] blocks)
    if (base === "poetry.lock" || base === "uv.lock") {
      hasLockfile = true;
      const blocks = rawText.split(/^\[\[package\]\]/m).slice(1);
      const pendingDeps: Array<{ from: string; depNames: string[] }> = [];
      const refByName = new Map<string, string>();
      for (const blk of blocks) {
        const nameM = blk.match(/^\s*name\s*=\s*"([^"]+)"/m);
        const verM = blk.match(/^\s*version\s*=\s*"([^"]+)"/m);
        const licM = blk.match(/^\s*license\s*=\s*"([^"]+)"/m);
        if (!nameM || !verM) continue;
        const name = normalizePkgName(nameM[1]);
        const ver = verM[1];
        const ref = makeBomRef("pypi", name, ver);
        refByName.set(name, ref);
        addComponent({
          "bom-ref": ref,
          type: "library",
          name,
          version: ver,
          purl: `pkg:pypi/${name}@${ver}`,
          licenses: licM ? [{ license: { id: licM[1] } }] : [],
          hashes: [],
          properties: [{ name: "aibom:source_file", value: rel }],
        });
        addEdge(rootRef, ref);

        // Poetry [package.dependencies] or uv dependencies = [ { name = "..." } ]
        const deps: string[] = [];
        const poetryDepSection = blk.match(/\[package\.dependencies\]([\s\S]*?)(?:\n\[|$)/);
        if (poetryDepSection) {
          for (const dl of poetryDepSection[1].split(/\r?\n/)) {
            const dm = dl.match(/^\s*([A-Za-z0-9._-]+)\s*=/);
            if (dm) deps.push(normalizePkgName(dm[1]));
          }
        }
        const uvDepsSection = blk.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
        if (uvDepsSection) {
          for (const m of uvDepsSection[1].matchAll(/name\s*=\s*"([^"]+)"/g)) {
            deps.push(normalizePkgName(m[1]));
          }
        }
        if (deps.length > 0) pendingDeps.push({ from: ref, depNames: deps });
      }
      for (const p of pendingDeps) {
        for (const dn of p.depNames) {
          const target = refByName.get(dn);
          if (target) addEdge(p.from, target);
        }
      }
    }

    // 3. package-lock.json
    if (base === "package-lock.json") {
      hasLockfile = true;
      try {
        const parsed = JSON.parse(rawText) as {
          packages?: Record<string, { version?: string; license?: string; dependencies?: Record<string, string> }>;
          dependencies?: Record<string, { version?: string; requires?: Record<string, string> }>;
        };
        const refByName = new Map<string, string>();
        const pendingEdges: Array<{ from: string; deps: string[] }> = [];

        if (parsed.packages && typeof parsed.packages === "object") {
          for (const [pkgPath, info] of Object.entries(parsed.packages)) {
            if (pkgPath === "") {
              if (info.dependencies) {
                pendingEdges.push({ from: rootRef, deps: Object.keys(info.dependencies) });
              }
              continue;
            }
            const name = pkgPath.replace(/^.*node_modules\//, "");
            if (!name || !info.version) continue;
            const ref = makeBomRef("npm", name, info.version);
            refByName.set(name, ref);
            addComponent({
              "bom-ref": ref,
              type: "library",
              name,
              version: info.version,
              purl: `pkg:npm/${name}@${info.version}`,
              licenses: info.license ? [{ license: { id: info.license } }] : [],
              hashes: [],
              properties: [{ name: "aibom:source_file", value: rel }],
            });
            if (info.dependencies) {
              pendingEdges.push({ from: ref, deps: Object.keys(info.dependencies) });
            }
          }
        } else if (parsed.dependencies && typeof parsed.dependencies === "object") {
          for (const [name, info] of Object.entries(parsed.dependencies)) {
            if (!info.version) continue;
            const ref = makeBomRef("npm", name, info.version);
            refByName.set(name, ref);
            addComponent({
              "bom-ref": ref,
              type: "library",
              name,
              version: info.version,
              purl: `pkg:npm/${name}@${info.version}`,
              licenses: [],
              hashes: [],
              properties: [{ name: "aibom:source_file", value: rel }],
            });
            addEdge(rootRef, ref);
            if (info.requires) pendingEdges.push({ from: ref, deps: Object.keys(info.requires) });
          }
        }

        for (const pe of pendingEdges) {
          for (const depName of pe.deps) {
            const target = refByName.get(depName);
            if (target) addEdge(pe.from, target);
          }
        }
      } catch {
        warnings.push(`malformed_json:${rel}`);
      }
    }

    // 3b. Bun v1 JSONC lockfile. Package tuples contain resolved versions and
    // workspace maps identify direct roots. This parser intentionally never runs Bun.
    if (base === "bun.lock") {
      hasLockfile = true;
      try {
        const parsed = parseJsonWithTrailingCommas(rawText) as {
          packages?: Record<string, [string?, string?, { dependencies?: Record<string, string> }?, ...unknown[]]>;
          workspaces?: Record<string, { dependencies?: Record<string, string>; devDependencies?: Record<string, string> }>;
        };
        const resolvedByName = new Map<string, Array<{ ref: string; version: string }>>();
        const pendingBunEdges: Array<{ from: string; deps: Record<string, string> }> = [];
        for (const [lockKey, tuple] of Object.entries(parsed.packages || {})) {
          const spec = typeof tuple?.[0] === "string" ? tuple[0] as string : "";
          const splitAt = spec.lastIndexOf("@");
          if (splitAt <= 0 || splitAt === spec.length - 1) continue;
          const name = spec.slice(0, splitAt);
          const resolvedVersion = spec.slice(splitAt + 1);
          const ref = makeBomRef("npm", name, resolvedVersion);
          addComponent({
            "bom-ref": ref,
            type: "library",
            name,
            version: resolvedVersion,
            purl: `pkg:npm/${name}@${resolvedVersion}`,
            licenses: [],
            hashes: [],
            properties: [
              { name: "aibom:source_file", value: rel },
              { name: "aibom:bun_lock_key", value: lockKey },
            ],
          });
          const refs = resolvedByName.get(name) || [];
          if (!refs.some((item) => item.ref === ref)) refs.push({ ref, version: resolvedVersion });
          resolvedByName.set(name, refs);
          if (tuple?.[2]?.dependencies && Object.keys(tuple[2].dependencies).length) {
            pendingBunEdges.push({ from: ref, deps: tuple[2].dependencies });
          }
        }
        const pickResolvedRef = (name: string, wantedRange?: string) => {
          const candidates = resolvedByName.get(name) || [];
          if (candidates.length <= 1 || !wantedRange) return candidates[0]?.ref;
          const exact = wantedRange.replace(/^[=v]/, "");
          const exactMatch = candidates.find((item) => item.version === exact);
          if (exactMatch) return exactMatch.ref;
          const rangeMatch = wantedRange.match(/^([~^])?(\d+)\.(\d+)(?:\.(\d+))?/);
          if (rangeMatch) {
            const [, operator, major, minor, patch] = rangeMatch;
            const compatible = candidates.filter(({ version }) => {
              const m = version.match(/^(\d+)\.(\d+)(?:\.(\d+))?/);
              if (!m || m[1] !== major) return false;
              if (operator === "~" || (!operator && patch !== undefined)) return m[2] === minor;
              return operator === "^" && Number(major) === 0 ? m[2] === minor : true;
            });
            if (compatible.length) return compatible.sort((a, b) => a.version.localeCompare(b.version, undefined, { numeric: true })).at(-1)?.ref;
          }
          return undefined;
        };
        const workspace = parsed.workspaces?.[""];
        const directDeps = { ...(workspace?.dependencies || {}), ...(workspace?.devDependencies || {}) };
        for (const [name, wantedRange] of Object.entries(directDeps)) {
          const ref = pickResolvedRef(name, wantedRange);
          if (ref) addEdge(rootRef, ref);
        }
        for (const pending of pendingBunEdges) {
          for (const [name, wantedRange] of Object.entries(pending.deps)) {
            const ref = pickResolvedRef(name, wantedRange);
            if (ref) addEdge(pending.from, ref);
          }
        }
      } catch {
        warnings.push(`malformed_bun_lock:${rel}`);
      }
    }

    // 4. yarn.lock
    if (base === "yarn.lock") {
      hasLockfile = true;
      const blocks = rawText.split(/\r?\n\r?\n/);
      for (const blk of blocks) {
        const hdr = blk.match(/^"?(@?[A-Za-z0-9._/-]+)@[^":\n]+/m);
        const ver = blk.match(/^\s+version\s+"([^"]+)"/m);
        if (hdr && ver) {
          const name = hdr[1];
          const ref = makeBomRef("npm", name, ver[1]);
          addComponent({
            "bom-ref": ref,
            type: "library",
            name,
            version: ver[1],
            purl: `pkg:npm/${name}@${ver[1]}`,
            licenses: [],
            hashes: [],
            properties: [{ name: "aibom:source_file", value: rel }],
          });
          addEdge(rootRef, ref);
        }
      }
    }

    // 5. pnpm-lock.yaml
    if (base === "pnpm-lock.yaml") {
      hasLockfile = true;
      try {
        const parsed = loadYaml(rawText) as { packages?: Record<string, { resolution?: unknown; dependencies?: Record<string, string> }> };
        if (parsed?.packages && typeof parsed.packages === "object") {
          for (const key of Object.keys(parsed.packages)) {
            const clean = key.replace(/^\//, "");
            const m = clean.match(/^(@?[^@]+)@([^(/]+)/);
            if (m) {
              const name = m[1];
              const ver = m[2];
              const ref = makeBomRef("npm", name, ver);
              addComponent({
                "bom-ref": ref,
                type: "library",
                name,
                version: ver,
                purl: `pkg:npm/${name}@${ver}`,
                licenses: [],
                hashes: [],
                properties: [{ name: "aibom:source_file", value: rel }],
              });
              addEdge(rootRef, ref);
            }
          }
        }
      } catch {
        warnings.push(`malformed_yaml:${rel}`);
      }
    }

    // 6. package.json fallback when lockfile is missing
    if (base === "package.json") {
      try {
        const parsed = JSON.parse(rawText) as {
          license?: string;
          dependencies?: Record<string, string>;
        };
        if (parsed.dependencies && !allFiles.some((f) => path.dirname(f) === path.dirname(fullPath) && /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/i.test(f))) {
          warnings.push(`missing_lockfile_for:${rel}`);
          for (const [name, verRange] of Object.entries(parsed.dependencies)) {
            const ref = makeBomRef("npm", name, verRange);
            addComponent({
              "bom-ref": ref,
              type: "library",
              name,
              version: verRange,
              purl: `pkg:npm/${name}`,
              licenses: [],
              hashes: [],
              properties: [{ name: "aibom:source_file", value: rel }, { name: "aibom:lockfile_missing", value: "true" }],
            });
            addEdge(rootRef, ref);
          }
        }
      } catch {
        warnings.push(`malformed_json:${rel}`);
      }
    }

    // 7. Dockerfile base image & pip installs
    if (base === "dockerfile" || base.endsWith(".dockerfile")) {
      for (const line of rawText.split(/\r?\n/)) {
        const fromM = line.match(/^\s*FROM\s+([^\s]+)(?:\s+AS\s+\S+)?/i);
        if (fromM) {
          const [img, tag = "latest"] = fromM[1].split(":");
          const ref = `oci:${img}@${tag}`;
          addComponent({
            "bom-ref": ref,
            type: "container",
            name: img,
            version: tag,
            purl: `pkg:oci/${encodeURIComponent(img)}?tag=${encodeURIComponent(tag)}`,
            licenses: [],
            hashes: [],
            properties: [{ name: "aibom:source_file", value: rel }],
          });
          addEdge(rootRef, ref);
        }
      }
    }

    // 8. Jupyter Notebook (.ipynb): imports + Hugging Face model references
    if (base.endsWith(".ipynb")) {
      try {
        const nb = JSON.parse(rawText) as { cells?: Array<{ cell_type?: string; source?: string[] | string }> };
        for (const cell of nb.cells || []) {
          if (cell.cell_type !== "code") continue;
          const src = Array.isArray(cell.source) ? cell.source.join("") : String(cell.source || "");
          for (const m of src.matchAll(/from_pretrained\(\s*["']([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)["']/g)) {
            const modelId = m[1];
            const ref = `hf-model:${modelId}@unpinned`;
            addComponent({
              "bom-ref": ref,
              type: "machine-learning-model",
              name: modelId,
              version: "unpinned",
              purl: `pkg:huggingface/${modelId}`,
              licenses: [],
              hashes: [],
              properties: [{ name: "aibom:source_file", value: rel }],
            });
            addEdge(rootRef, ref);
          }
          for (const m of src.matchAll(/load_dataset\(\s*["']([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)["']/g)) {
            const dsId = m[1];
            const ref = `hf-dataset:${dsId}@unpinned`;
            addComponent({
              "bom-ref": ref,
              type: "data",
              name: dsId,
              version: "unpinned",
              purl: `pkg:huggingface/${dsId}`,
              licenses: [],
              hashes: [],
              properties: [{ name: "aibom:source_file", value: rel }],
            });
            addEdge(rootRef, ref);
          }
        }
      } catch {
        warnings.push(`malformed_notebook:${rel}`);
      }
    }

    // 9. Vendored code detection
    if (/(^|\/)(vendor|vendored|third_party)\//.test(rel)) {
      const top = rel.split("/")[1] || path.basename(rel);
      const ref = `vendored:${top}@unknown`;
      if (!compMap.has(ref)) {
        addComponent({
          "bom-ref": ref,
          type: "library",
          name: top,
          version: "unknown",
          licenses: [],
          hashes: [],
          properties: [{ name: "aibom:vendored", value: "true" }, { name: "aibom:source_file", value: rel }],
        });
        addEdge(rootRef, ref);
      }
    }
  }

  // Model card metadata -> ML components & dataset components
  const modelCard = assessModelCard(readmeContent);
  for (const m of modelCard.extracted_models) {
    const ref = `hf-model:${m}@card`;
    addComponent({
      "bom-ref": ref,
      type: "machine-learning-model",
      name: m,
      version: "card",
      purl: `pkg:huggingface/${m}`,
      licenses: modelCard.extracted_license ? [{ license: { id: modelCard.extracted_license } }] : [],
      hashes: [],
      properties: [{ name: "aibom:source_file", value: "README.md" }],
    });
    addEdge(rootRef, ref);
  }
  for (const d of modelCard.extracted_datasets) {
    const ref = `hf-dataset:${d}@card`;
    addComponent({
      "bom-ref": ref,
      type: "data",
      name: d,
      version: "card",
      purl: `pkg:huggingface/${d}`,
      licenses: [],
      hashes: [],
      properties: [{ name: "aibom:source_file", value: "README.md" }],
    });
    addEdge(rootRef, ref);
  }

  // Detect conflicting versions across lockfiles
  for (const [k, versions] of seenVersionConflicts.entries()) {
    if (versions.size > 1) {
      warnings.push(`conflicting_versions:${k}=${Array.from(versions).sort().join(",")}`);
    }
  }
  if (!hasLockfile && allFiles.length > 0 && compMap.size === 0) {
    warnings.push("no_supported_dependency_manifests_found");
  }
  if (Date.now() - Date.parse(OFFLINE_OSV_UPDATED_AT) > 30 * 86_400_000) {
    warnings.push(`offline_osv_cache_stale:${OFFLINE_OSV_UPDATED_AT}`);
  }
  if (allFiles.length === 0) {
    warnings.push("empty_repository");
  }

  const components = Array.from(compMap.values()).sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));
  const dependencies: AibomDependencyEdge[] = Array.from(edgeMap.entries())
    .map(([ref, set]) => ({ ref, dependsOn: Array.from(set).sort() }))
    .sort((a, b) => a.ref.localeCompare(b.ref));
  const vulnerabilities = matchOfflineOsv(components);
  const projectWarnings = Array.from(new Set([...warnings, ...skippedFiles.map((f) => `manifest_too_large:${f}`)])).sort();

  // Deterministic serialNumber derived from canonical component/edge digest
  const digest = sha256Hex(JSON.stringify({ projectName, components, dependencies }));
  const serialNumber = `urn:uuid:${digest.slice(0, 8)}-${digest.slice(8, 12)}-5${digest.slice(13, 16)}-8${digest.slice(17, 20)}-${digest.slice(20, 32)}`;

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber,
    version: 1,
    metadata: {
      timestamp: options.deterministicTimestamp || new Date().toISOString(),
      tools: {
        components: [{ type: "application", name: "klyro-aibom-analyzer", version: WARDEN_VERSION }],
      },
      component: { type: "application", name: projectName, version: projectVersion },
    },
    components,
    dependencies,
    vulnerabilities,
    properties: [
      { name: "aibom:model_card_assessment", value: JSON.stringify(modelCard) },
      {
        name: "aibom:osv_cache_status",
        value: JSON.stringify({ mode: "offline_bundled_cache", updated_at: OFFLINE_OSV_UPDATED_AT, advisory_count: OFFLINE_OSV_ADVISORIES.length, stale_after_days: 30 }),
      },
      ...projectWarnings.map((warning) => ({ name: "aibom:warning", value: warning })),
    ],
  };
}

export function validateCycloneDx16Schema(bom: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!bom || typeof bom !== "object") return { valid: false, errors: ["BOM must be an object"] };
  const b = bom as Record<string, unknown>;
  if (b.bomFormat !== "CycloneDX") errors.push("bomFormat must be 'CycloneDX'");
  if (b.specVersion !== "1.6") errors.push("specVersion must be '1.6'");
  if (typeof b.serialNumber !== "string" || !/^urn:uuid:[0-9a-f-]{36}$/i.test(b.serialNumber)) {
    errors.push("serialNumber must be a valid urn:uuid");
  }
  if (typeof b.version !== "number" || b.version < 1) errors.push("version must be integer >= 1");
  if (!Array.isArray(b.components)) errors.push("components must be an array");
  else {
    const allowedTypes = new Set(["library", "machine-learning-model", "data", "container", "application", "framework"]);
    for (const c of b.components as Array<Record<string, unknown>>) {
      if (typeof c.name !== "string" || !c.name) errors.push("component missing name");
      if (typeof c["bom-ref"] !== "string" || !c["bom-ref"]) errors.push("component missing bom-ref");
      if (typeof c.type !== "string" || !allowedTypes.has(c.type)) errors.push(`invalid component type '${String(c.type)}'`);
    }
  }
  if (!Array.isArray(b.dependencies)) errors.push("dependencies must be an array");
  return { valid: errors.length === 0, errors };
}

export function diffMlBom(
  before: CycloneDx16MlBom,
  after: CycloneDx16MlBom,
): {
  added: string[];
  removed: string[];
  changed_versions: Array<{ name: string; before: string; after: string }>;
} {
  const mapBefore = new Map<string, AibomComponent>();
  const mapAfter = new Map<string, AibomComponent>();
  for (const c of before.components) mapBefore.set(`${c.type}:${c.name}`, c);
  for (const c of after.components) mapAfter.set(`${c.type}:${c.name}`, c);

  const added: string[] = [];
  const removed: string[] = [];
  const changedVersions: Array<{ name: string; before: string; after: string }> = [];

  for (const [k, c] of mapAfter.entries()) {
    const prev = mapBefore.get(k);
    if (!prev) added.push(c["bom-ref"]);
    else if (prev.version !== c.version) changedVersions.push({ name: c.name, before: prev.version, after: c.version });
  }
  for (const [k, c] of mapBefore.entries()) {
    if (!mapAfter.has(k)) removed.push(c["bom-ref"]);
  }

  return {
    added: added.sort(),
    removed: removed.sort(),
    changed_versions: changedVersions.sort((a, b) => a.name.localeCompare(b.name)),
  };
}

export interface SignedSbomEnvelope {
  bom: CycloneDx16MlBom;
  canonical_sha256: string;
  signature_hex: string;
  public_key_pem: string;
}

export function signSbomEnvelope(bom: CycloneDx16MlBom, keyPair: { privateKey: crypto.KeyObject; publicKey: crypto.KeyObject }): SignedSbomEnvelope {
  const canonical = JSON.stringify(bom);
  const canonicalSha = sha256Hex(canonical);
  const sig = crypto.sign(null, Buffer.from(canonical, "utf8"), keyPair.privateKey).toString("hex");
  return {
    bom,
    canonical_sha256: canonicalSha,
    signature_hex: sig,
    public_key_pem: keyPair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function verifySbomEnvelope(env: SignedSbomEnvelope): { valid: boolean; reason: string } {
  const canonical = JSON.stringify(env.bom);
  const actualSha = sha256Hex(canonical);
  if (actualSha !== env.canonical_sha256) {
    return { valid: false, reason: "canonical_sha256_mismatch_tampered_bom" };
  }
  const pubKey = crypto.createPublicKey(env.public_key_pem);
  const ok = crypto.verify(null, Buffer.from(canonical, "utf8"), pubKey, Buffer.from(env.signature_hex, "hex"));
  return ok ? { valid: true, reason: "signature_verified" } : { valid: false, reason: "ed25519_signature_invalid" };
}

/**
 * Produces a deterministic, canonicalized CycloneDX 1.6 ML-BOM where components,
 * dependencies, vulnerabilities, and properties are sorted identically across runs
 * so byte-for-byte diffs and Ed25519 signatures remain stable.
 */
export function canonicalizeCycloneDx(bom: CycloneDx16MlBom): CycloneDx16MlBom {
  const components = [...bom.components]
    .map((c) => ({
      ...c,
      licenses: [...c.licenses].sort((a, b) => a.license.id.localeCompare(b.license.id)),
      hashes: [...c.hashes].sort((a, b) => a.alg.localeCompare(b.alg) || a.content.localeCompare(b.content)),
      properties: [...c.properties].sort((a, b) => a.name.localeCompare(b.name) || a.value.localeCompare(b.value)),
    }))
    .sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));

  const dependencies = [...bom.dependencies]
    .map((d) => ({ ref: d.ref, dependsOn: [...new Set(d.dependsOn)].sort() }))
    .sort((a, b) => a.ref.localeCompare(b.ref));

  const vulnerabilities = [...bom.vulnerabilities]
    .map((v) => ({
      ...v,
      affects: [...v.affects].sort((a, b) => a.ref.localeCompare(b.ref)),
    }))
    .sort((a, b) => a.id.localeCompare(b.id) || (a.affects[0]?.ref || "").localeCompare(b.affects[0]?.ref || ""));

  const properties = [...bom.properties].sort(
    (a, b) => a.name.localeCompare(b.name) || a.value.localeCompare(b.value),
  );

  return {
    ...bom,
    components,
    dependencies,
    vulnerabilities,
    properties,
  };
}

export interface PersistentOsvEnrichmentOptions {
  store?: import("./osv-client.ts").OsvCacheStore;
  allowNetwork?: boolean;
  offlineOnly?: boolean;
  ttlSeconds?: number;
  apiBaseUrl?: string;
}

/**
 * Generates a canonical CycloneDX 1.6 ML-BOM enriched with the persistent OSV client
 * (replacing the stale offline table as default) and records explicit freshness states:
 * `live_cached` | `no_vulnerabilities_found` | `not_queried` | `data_stale` | `offline_snapshot`.
 */
export async function generateProjectMlBomWithOsv(
  projectDir: string,
  options: {
    projectName?: string;
    projectVersion?: string;
    deterministicTimestamp?: string;
    osv?: PersistentOsvEnrichmentOptions;
  } = {},
): Promise<{
  bom: CycloneDx16MlBom;
  osv_freshness: import("./osv-client.ts").OsvFreshnessState;
  osv_fetched_at: string | null;
  osv_cache_hits: number;
  osv_live_fetches: number;
}> {
  const { queryOsvBatch } = await import("./osv-client.ts");
  const base = generateProjectMlBom(projectDir, options);

  const queryPkgs: Array<{ ref: string; ecosystem: "npm" | "PyPI" | "Go" | "crates.io"; name: string; version: string }> = [];
  for (const c of base.components) {
    if (!c.purl || !c.version || c.version === "unpinned" || c.version === "unknown" || c.version.startsWith("git+")) {
      continue;
    }
    const cleanVer = c.version.replace(/^[=<>~^!]+/, "");
    if (!cleanVer) continue;
    if (c.purl.startsWith("pkg:npm/")) {
      queryPkgs.push({ ref: c["bom-ref"], ecosystem: "npm", name: c.name, version: cleanVer });
    } else if (c.purl.startsWith("pkg:pypi/")) {
      queryPkgs.push({ ref: c["bom-ref"], ecosystem: "PyPI", name: c.name, version: cleanVer });
    } else if (c.purl.startsWith("pkg:golang/")) {
      queryPkgs.push({ ref: c["bom-ref"], ecosystem: "Go", name: c.name, version: cleanVer });
    } else if (c.purl.startsWith("pkg:cargo/")) {
      queryPkgs.push({ ref: c["bom-ref"], ecosystem: "crates.io", name: c.name, version: cleanVer });
    }
  }

  const osvRes = await queryOsvBatch(
    queryPkgs.map((q) => ({ ecosystem: q.ecosystem, name: q.name, version: q.version })),
    {
      store: options.osv?.store,
      allowNetwork: options.osv?.allowNetwork,
      offlineOnly: options.osv?.offlineOnly,
      ttlSeconds: options.osv?.ttlSeconds,
      apiBaseUrl: options.osv?.apiBaseUrl,
    },
  );

  const vulns: AibomVulnerability[] = [];
  for (let i = 0; i < queryPkgs.length; i++) {
    const q = queryPkgs[i];
    const r = osvRes.results[i];
    if (!r) continue;
    for (const adv of r.advisories) {
      vulns.push({
        id: adv.id,
        source: { name: "OSV", url: adv.url },
        ratings: [{ severity: adv.severity }],
        affects: [{ ref: q.ref }],
        description: adv.summary,
      });
    }
  }

  const filteredProps = base.properties.filter((p) => p.name !== "aibom:osv_cache_status");
  filteredProps.push({
    name: "aibom:osv_cache_status",
    value: JSON.stringify({
      mode: osvRes.freshness,
      updated_at: osvRes.fetched_at,
      queried_count: osvRes.queried_count,
      cache_hits: osvRes.cache_hits,
      live_fetches: osvRes.live_fetches,
      ttl_seconds: osvRes.ttl_seconds,
      warnings: osvRes.warnings,
    }),
  });

  const canonical = canonicalizeCycloneDx({
    ...base,
    vulnerabilities: vulns,
    properties: filteredProps,
  });

  return {
    bom: canonical,
    osv_freshness: osvRes.freshness,
    osv_fetched_at: osvRes.fetched_at,
    osv_cache_hits: osvRes.cache_hits,
    osv_live_fetches: osvRes.live_fetches,
  };
}

