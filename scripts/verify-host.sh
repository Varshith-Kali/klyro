#!/usr/bin/env bash
# Workstream 9.2 — Fail-Fast Linux/macOS Host Verification Kit for the platform.
# Captures raw transcripts under evidence/host-runs/<timestamp>/ and exits immediately on failure.
set -euo pipefail

STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_DIR="$(pwd)/evidence/host-runs/${STAMP}"
mkdir -p "${OUT_DIR}"

run_step() {
  local name="$1"
  shift
  echo "=== [${name}] ==="
  local log="${OUT_DIR}/${name}.log"
  if "$@" 2>&1 | tee "${log}"; then
    echo "PASS [${name}]"
  else
    local code=$?
    echo "FAIL [${name}] exit=${code} — see ${log}" >&2
    exit "${code}"
  fi
}

run_step "01-doctor" npm run doctor
run_step "02-build-and-typecheck" bash -c "npm run build && npm run lint"
run_step "03-unit-and-integration" npx vitest run src/tests tests/qa tests/validation
run_step "04-conformance" npm run conformance
run_step "05-osv-live-controls" npm run osv-controls
run_step "06-ui-wiring-and-contracts" bash -c "npm run ui-wiring-check && npx tsx scripts/check-contracts.mjs && node scripts/check-no-artex.mjs"
run_step "07-perf-baseline" npm run perf-baseline-cloud
run_step "08-load-test" npm run load-test
run_step "09-claims-check" npm run claims-check

if [ -d "data/real-models" ]; then
  run_step "10-real-small-models" npx tsx scripts/scan-real-model-fixtures.mjs
else
  echo "SKIP [10-real-small-models] data/real-models not present"
fi

if [ "${SKIP_PLAYWRIGHT:-0}" != "1" ] && command -v playwright >/dev/null 2>&1; then
  run_step "11-playwright-e2e" npx playwright test
else
  echo "SKIP [11-playwright-e2e]"
fi

if [ "${SKIP_LIGHTHOUSE:-0}" != "1" ] && command -v lhci >/dev/null 2>&1; then
  run_step "12-lighthouse-ci" lhci autorun --config=lighthouserc.json
else
  echo "SKIP [12-lighthouse-ci]"
fi

echo "ALL HOST VERIFICATION STEPS COMPLETED. Transcripts saved to ${OUT_DIR}"
