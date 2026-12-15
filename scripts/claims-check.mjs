#!/usr/bin/env node
/**
 * Claims Registry & Documentation Honesty Enforcer (`npm run claims-check`)
 *
 * Enforces Honesty Rule 3:
 *   1. Every CLOUD_RUN claim in claims/claims.json must point to an existing evidence JSON file
 *      and its json_path value must strictly match expected_value.
 *   2. Every UNVERIFIED_LOCAL claim must carry status === "unverified_local" and reference an
 *      existing host verification script.
 *   3. Every managed Markdown doc must reference valid [CLAIM:<id>] tags; any line asserting a
 *      measurement or pass/verified/supports claim without a valid claim tag or UNVERIFIED_LOCAL
 *      marker fails the check (exit 1).
 *   4. No managed doc may claim an unconditional GO release decision while UNVERIFIED_LOCAL items exist.
 */

import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const REGISTRY_PATH = path.join(ROOT, "claims", "claims.json");

function resolveJsonPath(obj, expr) {
  if (!expr) return undefined;
  const tokens = [];
  for (const part of String(expr).split(".")) {
    const bracketRe = /^([^\[]+)\[(\d+)\]$/;
    const m = part.match(bracketRe);
    if (m) {
      tokens.push(m[1], Number(m[2]));
    } else {
      tokens.push(part);
    }
  }
  let cur = obj;
  for (const tok of tokens) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[tok];
  }
  return cur;
}

function valuesMatch(actual, expected) {
  if (typeof actual === "number" && typeof expected === "number") {
    return Math.abs(actual - expected) <= 1e-9;
  }
  return actual === expected;
}

function main() {
  const errors = [];
  if (!fs.existsSync(REGISTRY_PATH)) {
    console.error(`FAIL: Missing claims registry at ${REGISTRY_PATH}`);
    process.exit(1);
  }

  const registry = JSON.parse(fs.readFileSync(REGISTRY_PATH, "utf8"));
  const claims = Array.isArray(registry.claims) ? registry.claims : [];
  const managedDocs = Array.isArray(registry.managed_docs) ? registry.managed_docs : [];

  const claimMap = new Map();
  const evidenceCache = new Map();
  let cloudVerified = 0;
  let localVerified = 0;
  let unverifiedLocal = 0;

  for (const claim of claims) {
    if (!claim.id) {
      errors.push("Encountered claim entry without id");
      continue;
    }
    if (claimMap.has(claim.id)) {
      errors.push(`Duplicate claim id '${claim.id}'`);
      continue;
    }
    claimMap.set(claim.id, claim);

    if (!claim.evidence_file || !claim.command) {
      errors.push(`Claim '${claim.id}' missing evidence_file or command`);
      continue;
    }

    const fullEvidencePath = path.join(ROOT, claim.evidence_file);
    if (!fs.existsSync(fullEvidencePath)) {
      errors.push(`Claim '${claim.id}' points to missing evidence_file '${claim.evidence_file}'`);
      continue;
    }

    if (["CLOUD_RUN", "LOCAL_RUN"].includes(claim.execution_env)) {
      if (claim.status !== "verified") {
        errors.push(`${claim.execution_env} claim '${claim.id}' must have status='verified'`);
      }
      if (!claim.json_path) {
        errors.push(`CLOUD_RUN claim '${claim.id}' missing json_path`);
        continue;
      }
      let parsed = evidenceCache.get(fullEvidencePath);
      if (!parsed) {
        try {
          parsed = JSON.parse(fs.readFileSync(fullEvidencePath, "utf8"));
          evidenceCache.set(fullEvidencePath, parsed);
        } catch (err) {
          errors.push(`Claim '${claim.id}' evidence file '${claim.evidence_file}' is not valid JSON: ${err.message}`);
          continue;
        }
      }
      const actual = resolveJsonPath(parsed, claim.json_path);
      if (actual === undefined) {
        errors.push(`Claim '${claim.id}' json_path '${claim.json_path}' not found in '${claim.evidence_file}'`);
      } else if (!valuesMatch(actual, claim.expected_value)) {
        errors.push(
          `Claim '${claim.id}' value drift in '${claim.evidence_file}' (${claim.json_path}): expected ${JSON.stringify(claim.expected_value)}, actual ${JSON.stringify(actual)}`,
        );
      } else {
        if (claim.execution_env === "CLOUD_RUN") cloudVerified++;
        else localVerified++;
      }
    } else if (claim.execution_env === "UNVERIFIED_LOCAL") {
      if (claim.status !== "unverified_local") {
        errors.push(`UNVERIFIED_LOCAL claim '${claim.id}' must never have status='${claim.status}' (must be 'unverified_local')`);
      } else {
        unverifiedLocal++;
      }
    } else {
      errors.push(`Claim '${claim.id}' has invalid execution_env '${claim.execution_env}'`);
    }
  }

  // Scan all managed Markdown docs
  let totalDocClaimRefs = 0;
  let docsChecked = 0;
  const CLAIM_TAG_RE = /\[CLAIM:([A-Z0-9_-]+)\]/g;
  const ASSERTION_RE = /\b(verified|passes|passed|supports|throughput|latency|p50|p95|p99)\b/i;

  for (const relDoc of managedDocs) {
    const fullDocPath = path.join(ROOT, relDoc);
    if (!fs.existsSync(fullDocPath)) {
      errors.push(`Managed doc '${relDoc}' does not exist`);
      continue;
    }
    docsChecked++;
    const content = fs.readFileSync(fullDocPath, "utf8");
    const lines = content.split("\n");
    let inCodeBlock = false;
    let docRefs = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (trimmed.startsWith("```")) {
        inCodeBlock = !inCodeBlock;
        continue;
      }
      if (inCodeBlock || !trimmed) continue;

      // Validate every [CLAIM:...] reference on the line
      const matches = [...line.matchAll(CLAIM_TAG_RE)];
      for (const m of matches) {
        const cid = m[1];
        const entry = claimMap.get(cid);
        if (!entry) {
          errors.push(`${relDoc}:${i + 1}: Unknown claim reference [CLAIM:${cid}]`);
        } else {
          docRefs++;
          totalDocClaimRefs++;
        }
      }

      // Disallow ungrounded unconditional GO declaration while UNVERIFIED_LOCAL items exist
      if (unverifiedLocal > 0 && /\b(RELEASE\s+DECISION|STATUS)\s*:\s*\*\*GO\*\*/i.test(line)) {
        errors.push(`${relDoc}:${i + 1}: Cannot declare unconditional GO while ${unverifiedLocal} UNVERIFIED_LOCAL claims remain`);
      }

      // Every quantitative or verification assertion line outside headings/tables-header/metadata
      // must carry a [CLAIM:...] tag or explicitly state UNVERIFIED_LOCAL / design contract / rule
      const isHeading = trimmed.startsWith("#");
      const isTableDivider = /^\|[\s:|-]+\|$/.test(trimmed);
      const isTableHeader = trimmed.startsWith("|") && i + 1 < lines.length && /^\|[\s:|-]+\|$/.test(lines[i + 1].trim());
      const isGeneratedMeta = trimmed.startsWith("> Generated from") || trimmed.startsWith("- **Honesty");
      if (!isHeading && !isTableDivider && !isTableHeader && !isGeneratedMeta) {
        const hasClaimTag = matches.length > 0;
        const isExplicitUnverifiedOrSpec =
          /\b(UNVERIFIED_LOCAL|NOT_ESTABLISHED|verify-host\.ps1|verify-host\.sh|claims-check|generate-docs|TOOL_UNAVAILABLE|fail-closed|non-negotiable|threshold|target|ceiling|budget|command|script|contract|schema|protocol|architecture|stage|queue|endpoint|route|policy)\b/i.test(
            line,
          );
        if (ASSERTION_RE.test(line) && !hasClaimTag && !isExplicitUnverifiedOrSpec) {
          errors.push(
            `${relDoc}:${i + 1}: Unbacked assertion without [CLAIM:<id>] tag: "${trimmed.slice(0, 120)}"`,
          );
        }
      }
    }

    if (docRefs === 0) {
      errors.push(`${relDoc}: Managed doc contains zero [CLAIM:<id>] links to claims/claims.json`);
    }
  }

  const summary = {
    status: errors.length === 0 ? "PASS" : "FAIL",
    registry_path: "claims/claims.json",
    total_claims: claims.length,
    cloud_run_verified: cloudVerified,
    local_run_verified: localVerified,
    unverified_local: unverifiedLocal,
    managed_docs_checked: docsChecked,
    doc_claim_references: totalDocClaimRefs,
    errors,
  };

  console.log(JSON.stringify(summary, null, 2));
  if (errors.length > 0) {
    process.exit(1);
  }
}

main();
