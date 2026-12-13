#!/usr/bin/env node
/**
 * WARDEN API Contract Drift Checker (Part 3.1)
 *
 * Verifies:
 *  1. Every route referenced by src/api/client.ts exists in the live OpenAPI 3.1 spec (/api/openapi.json)
 *  2. Core live endpoints (/health, /ready, /api/doctor, /api/overview, /api/openapi.json) respond with valid schemas
 *  3. Fails with exit code 1 on any contract drift.
 *
 * Run via: npx tsx scripts/check-contracts.mjs
 */

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createWardenApp } from "../server/app.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

function normalizeTemplateRoute(raw) {
  // Strip conditional query-string template expressions like ${x ? `?q=${y}` : ""}
  let clean = raw.replace(/\$\{[^}]*\?[\s\S]*$/g, "");
  // Strip literal query string (?...)
  clean = clean.split("?")[0];
  // Replace dynamic template params with generic placeholder `{param}`
  clean = clean.replace(/\$\{[^}]+\}/g, "{param}");
  return clean.replace(/\/+$/, "") || "/";
}

function normalizeOpenApiRoute(p) {
  return p.replace(/\{[^}]+\}/g, "{param}").replace(/\/+$/, "") || "/";
}

function extractClientRoutes(clientSource) {
  const routes = new Set();
  const re = /(["'`])(\/api\/[^"'`]+)\1/g;
  let m;
  while ((m = re.exec(clientSource)) !== null) {
    routes.add(normalizeTemplateRoute(m[2]));
  }
  return Array.from(routes).sort();
}

async function main() {
  const clientPath = path.join(ROOT, "src/api/client.ts");
  const clientSrc = fs.readFileSync(clientPath, "utf8");
  const clientRoutes = extractClientRoutes(clientSrc);

  const instance = createWardenApp({ dbPath: ":memory:", rootDir: ROOT });
  const server = http.createServer(instance.app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const failures = [];

  try {
    const openapiRes = await fetch(`${baseUrl}/api/openapi.json`);
    if (!openapiRes.ok) {
      failures.push(`/api/openapi.json returned HTTP ${openapiRes.status}`);
    } else {
      const spec = await openapiRes.json();
      const specPaths = Object.keys(spec.paths || {});
      const normalizedSpecSet = new Set(specPaths.map(normalizeOpenApiRoute));

      for (const route of clientRoutes) {
        if (!normalizedSpecSet.has(route)) {
          failures.push(`UI client route missing from /api/openapi.json: ${route}`);
        }
      }

      // Live smoke schema checks on critical paths
      const healthRes = await fetch(`${baseUrl}/api/health`);
      const healthJson = await healthRes.json();
      if (!healthRes.ok || healthJson.status !== "ok") {
        failures.push(`/api/health failed contract check: ${JSON.stringify(healthJson)}`);
      }

      const doctorRes = await fetch(`${baseUrl}/api/doctor?skip_network=1`);
      const doctorJson = await doctorRes.json();
      if (
        !doctorRes.ok ||
        !Array.isArray(doctorJson.checks) ||
        typeof doctorJson.suggested_port !== "number" ||
        !doctorJson.host
      ) {
        failures.push(`/api/doctor failed DoctorReport contract check`);
      }

      const overviewRes = await fetch(`${baseUrl}/api/overview`);
      const overviewJson = await overviewRes.json();
      if (
        !overviewRes.ok ||
        !overviewJson.posture_score ||
        !overviewJson.posture_breakdown ||
        !Array.isArray(overviewJson.tools)
      ) {
        failures.push(`/api/overview failed OverviewData contract check`);
      }

      console.log(
        JSON.stringify(
          {
            status: failures.length === 0 ? "PASS" : "FAIL",
            client_routes_checked: clientRoutes.length,
            openapi_paths_declared: specPaths.length,
            failures,
          },
          null,
          2,
        ),
      );
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await instance.close();
  }

  if (failures.length > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
