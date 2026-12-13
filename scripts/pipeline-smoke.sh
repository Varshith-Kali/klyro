#!/usr/bin/env bash
set -euo pipefail

# Smoke-test only the temporary instance created by scripts/test-instance.mjs.
BASE_URL="${TEST_INSTANCE_URL:-}"
if [[ -z "$BASE_URL" ]]; then
  echo "TEST_INSTANCE_URL is required; run this check through npm run test:instance." >&2
  exit 2
fi

echo "[smoke] 1. Checking /api/health"
curl -fsS "$BASE_URL/api/health" | head -c 300; echo ""

echo "[smoke] 2. Checking /api/doctor"
curl -fsS "$BASE_URL/api/doctor" | head -c 300; echo ""

echo "[smoke] 3. Checking /api/overview"
curl -fsS "$BASE_URL/api/overview" | head -c 300; echo ""

echo "[smoke] 4. Checking /api/openapi.json"
curl -fsS "$BASE_URL/api/openapi.json" | grep -q '"openapi":"3.1.0"' && echo "OpenAPI 3.1.0 verified"

echo "[smoke] Full pipeline smoke checks completed."
