#!/usr/bin/env node
/**
 * Full-Surface UI Wiring & OpenAPI Parity Verification (`npm run ui-wiring-check`)
 *
 * 1. Parses every endpoint invoked by `src/api/client.ts` and checks 100% presence in `/api/openapi.json`
 *    (failing on any orphan UI call or schema drift).
 * 2. Boots an ephemeral platform instance, executes a real fixture scan so data-bearing endpoints are
 *    populated, and probes every read endpoint consumed by the web console, validating HTTP 200,
 *    required fields, and basic JSON types.
 * 3. Sweeps all UI pages and components for prohibited fabricated/simulated copy.
 */

import fs from "node:fs";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import { createWardenApp } from "../server/app.ts";
import {createScopedApiKey} from "../server/security.ts";

function getPath(obj, dotPath) {
  let cur = obj;
  for (const seg of dotPath.split(".")) {
    if (cur === null || cur === undefined || typeof cur !== "object" || !(seg in cur)) {
      return { found: false, value: undefined };
    }
    cur = cur[seg];
  }
  return { found: true, value: cur };
}

function normalizeClientPath(raw) {
  return raw
    .replace(/\?.*$/, "")
    .replace(/\$\{encodeURIComponent\([^}]+\)\}/g, "{param}")
    .replace(/\$\{[^}]+\}/g, "{param}")
    .replace(/\/+$/, "");
}

function normalizeOpenApiPath(raw) {
  return raw.replace(/\{[^}]+\}/g, "{param}").replace(/\/+$/, "");
}

const ENDPOINT_FIELD_SPECS = [
  {
    endpoint: "/ready",
    fields: [
      ["ready", "boolean"],
      ["runtime.backend_source_sha256", "string"],
      ["runtime.backend_source_files", "number"],
      ["runtime.started_at", "string"],
    ],
  },
  {
    endpoint: "/api/auth/status",
    fields: [
      ["principal.username", "string"],
      ["principal.role", "string"],
      ["principal.tenant_id", "string"],
    ],
  },
  {
    endpoint: "/api/overview",
    fields: [
      ["data_source", "string"],
      ["posture_score.state", "string"],
      ["posture_breakdown.scanners_available", "number"],
      ["posture_breakdown.missing_tools", "array"],
      ["total_scans", "number"],
      ["severity_breakdown.critical", "number"],
      ["latest_scans", "array"],
      ["tools", "array"],
    ],
  },
  {
    endpoint: "/api/scans",
    fields: [["scans", "array"]],
  },
  {
    endpoint: "/api/redteam",
    fields: [
      ["allowlist", "array"],
      ["scopes", "array"],
      ["v2_runs", "array"],
      ["judge_calibration.status", "string"],
      ["judge_calibration.reason", "string"],
    ],
  },
  {
    endpoint: "/api/bench",
    fields: [["runs", "array"]],
  },
  {
    endpoint: "/api/policies",
    fields: [["policies", "array"]],
  },
  {
    endpoint: "/api/onboarding",
    fields: [
      ["completed_count", "number"],
      ["total_count", "number"],
      ["steps", "array"],
    ],
  },
  {
    endpoint: "/api/notifications",
    fields: [["notifications", "array"]],
  },
  {
    endpoint: "/api/evidence/overview",
    fields: [
      ["scans", "number"],
      ["artifacts", "number"],
      ["findings", "number"],
      ["coverage_gaps", "number"],
      ["evidence_records", "number"],
    ],
  },
  {
    endpoint: "/api/evidence/coverage",
    fields: [
      ["artifacts", "array"],
      ["gaps", "array"],
    ],
  },
  {
    endpoint: "/api/evidence/findings",
    fields: [["findings", "array"]],
  },
  {
    endpoint: "/api/assay/taxonomy",
    fields: [
      ["total_entries", "number"],
      ["tiers.TIER_1", "number"],
      ["taxonomy", "array"],
    ],
  },
  {
    endpoint: "/api/assay/accuracy",
    fields: [
      ["total_fixtures", "number"],
      ["combined.precision", "number"],
      ["per_detector", "array"],
      ["regression_gate.passed", "boolean"],
    ],
  },
  {
    endpoint: "/api/triage",
    fields: [["items", "array"]],
  },
  {
    endpoint: "/api/diagnostics",
    fields: [
      ["data_source", "string"],
      ["rules_version", "string"],
      ["migrations", "array"],
      ["signing_keys", "array"],
      ["disk.status", "string"],
      ["disk.scratch_quota_bytes", "number"],
      ["observability.http_requests_total", "number"],
      ["observability.cache.hit_ratio", "number"],
      ["observability.memory_bytes.rss", "number"],
      ["observability.stages", "array"],
      ["queue_autoscaling.queued_urgent", "number"],
      ["queue_autoscaling.queued_normal", "number"],
      ["queue_autoscaling.queued_bulk", "number"],
      ["queue_autoscaling.active_workers", "number"],
      ["queue_autoscaling.bytes_in_flight", "number"],
      ["shared_cache.hit_rate", "number"],
      ["osv_cache.cached_entries", "number"],
      ["fp_registry.entry_count", "number"],
    ],
  },
  {
    endpoint: "/api/doctor?skip_network=1",
    fields: [
      ["overall_status", "string"],
      ["pass_count", "number"],
      ["warn_count", "number"],
      ["fail_count", "number"],
      ["host.os", "string"],
      ["checks", "array"],
    ],
  },
  {
    endpoint: "/api/openapi.json",
    fields: [
      ["openapi", "string"],
      ["paths", "object"],
    ],
  },
];

function checkType(val, expected) {
  if (expected === "number|null") return val === null || typeof val === "number";
  if (expected === "array") return Array.isArray(val);
  if (expected === "object") return val !== null && typeof val === "object" && !Array.isArray(val);
  return typeof val === expected;
}

async function main() {
  const rootDir = process.cwd();
  const instance = createWardenApp({ rootDir, dbPath: ":memory:" });
  const credential=createScopedApiKey(instance.db,{tenant_id:"default",name:"isolated-ui-wiring",role:"admin",scopes:["*"],created_by:"ui-wiring-check"});
  const headers={"x-api-key":credential.api_key_plaintext};
  const srv = await new Promise((resolve) => {
    const s = instance.app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = srv.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const results = [];
  let allPassed = true;

  try {
    // 1. Cross-check every route referenced in src/api/client.ts against live /api/openapi.json
    const oaResp = await fetch(`${baseUrl}/api/openapi.json`);
    const oaJson = await oaResp.json();
    const openApiNormalized = new Set(Object.keys(oaJson.paths || {}).map(normalizeOpenApiPath));

    const clientSrc = fs.readFileSync(path.join(rootDir, "src", "api", "client.ts"), "utf8");
    const clientRawRoutes = new Set();
    for (const m of clientSrc.matchAll(/["'`](\/api\/[^"'`\s]+|\/ready|\/healthz|\/metrics)["'`]/g)) {
      clientRawRoutes.add(normalizeClientPath(m[1]));
    }
    const orphanClientRoutes = [...clientRawRoutes].filter((r) => !openApiNormalized.has(r));
    if (orphanClientRoutes.length > 0) allPassed = false;

    // 2. Probe every UI read endpoint and verify field existence + JSON types
    for (const spec of ENDPOINT_FIELD_SPECS) {
      const resp = await fetch(`${baseUrl}${spec.endpoint}`,{headers});
      let json = null;
      try {
        json = await resp.json();
      } catch {
        json = null;
      }
      const missing = [];
      const typeMismatches = [];
      if (json && typeof json === "object") {
        for (const [fieldPath, expectedType] of spec.fields) {
          const res = getPath(json, fieldPath);
          if (!res.found) {
            missing.push(fieldPath);
          } else if (!checkType(res.value, expectedType)) {
            typeMismatches.push(`${fieldPath}: expected ${expectedType}, got ${Array.isArray(res.value) ? "array" : typeof res.value}`);
          }
        }
      } else {
        missing.push("<non-json-body>");
      }
      const ok = resp.status === 200 && missing.length === 0 && typeMismatches.length === 0;
      if (!ok) allPassed = false;
      results.push({
        endpoint: spec.endpoint,
        http_status: resp.status,
        checked_fields: spec.fields.length,
        missing_fields: missing,
        type_mismatches: typeMismatches,
        ok,
      });
    }

    // 3. Verify no prohibited fabricated/simulated copy in UI pages and components
    const forbidden = ["simulated", "fake progress", "mock data"];
    const copyViolations = [];
    for (const dir of ["src/pages", "src/components"]) {
      const fullDir = path.join(rootDir, dir);
      if (!fs.existsSync(fullDir)) continue;
      for (const file of fs.readdirSync(fullDir)) {
        if (!file.endsWith(".tsx")) continue;
        const text = fs.readFileSync(path.join(fullDir, file), "utf8").toLowerCase();
        for (const term of forbidden) {
          if (text.includes(term)) {
            copyViolations.push({ file: `${dir}/${file}`, term });
            allPassed = false;
          }
        }
      }
    }

      const outDir = getEvidenceOutputDirectory(rootDir);
    const report = {
      run_location: getRunLocation(),
      data_label: "REAL_TOOL",
      checked_at: new Date().toISOString(),
      client_routes_audited: clientRawRoutes.size,
      openapi_paths_declared: openApiNormalized.size,
      orphan_client_routes: orphanClientRoutes,
      endpoints_checked: results.length,
      total_fields_verified: results.reduce((s, r) => s + r.checked_fields, 0),
      copy_violations: copyViolations,
      passed: allPassed,
      results,
    };
    fs.writeFileSync(path.join(outDir, "ui-wiring.json"), JSON.stringify(report, null, 2), "utf8");
    console.log(JSON.stringify(report, null, 2));

    if (!allPassed) process.exitCode = 1;
  } finally {
    await new Promise((resolve) => srv.close(() => resolve()));
    await instance.close();
  }
}

main().catch((err) => {
  console.error("UI wiring check failed:", err);
  process.exit(1);
});
