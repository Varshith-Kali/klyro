#!/usr/bin/env bash
set -euo pipefail

# WARDEN Full Pipeline Smoke Test against a running instance (default http://127.0.0.1:3000)
BASE_URL="${WARDEN_BASE_URL:-http://127.0.0.1:3000}"

echo "[smoke] 1. Checking /api/health"
curl -fsS "$BASE_URL/api/health" | head -c 300; echo ""

echo "[smoke] 2. Checking /api/doctor"
curl -fsS "$BASE_URL/api/doctor" | head -c 300; echo ""

echo "[smoke] 3. Checking /api/overview"
curl -fsS "$BASE_URL/api/overview" | head -c 300; echo ""

echo "[smoke] 4. Checking /api/openapi.json"
curl -fsS "$BASE_URL/api/openapi.json" | grep -q '"openapi":"3.1.0"' && echo "OpenAPI 3.1.0 verified"

echo "[smoke] Full pipeline smoke checks completed."
