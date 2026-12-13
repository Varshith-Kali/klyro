#!/usr/bin/env bash
# Fail-Fast Linux/macOS Host Verification Kit for the platform.
# Captures raw transcripts under evidence/host-runs/<timestamp>/ and exits immediately on first failure
# with the failing command and last 40 lines of the step log.
set -euo pipefail

STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_DIR="$(pwd)/evidence/host-runs/${STAMP}"
mkdir -p "${OUT_DIR}"

run_step() {
  local name="$1"
  shift
  echo "=== [${name}] $* ==="
  local log="${OUT_DIR}/${name}.log"
  if "$@" 2>&1 | tee "${log}"; then
    echo "PASS [${name}]"
  else
    local code=$?
    echo "FAIL [${name}] exit=${code} — command: $*" >&2
    echo "--- Log tail (${log}) ---" >&2
    tail -n 40 "${log}" >&2 || true
    exit "${code}"
  fi
}

run_step "01-lockfile-and-secrets" bash -c "bun run check:lockfile && bun run check:secrets && bun run check:doc-commands"
run_step "01a-scanner-input-no-load-guard" python3 scripts/check-no-model-load.py
run_step "02-doctor" bun run doctor
run_step "03-code-quality-and-typecheck" bash -c "bun run check:quality && bun run lint"
run_step "04-unit-integration-security" bun run test
run_step "05-mutation-testing" bun run test:mutation
run_step "06-graph-audit-and-scale" bash -c "bun x vitest run src/tests/graph_audit.test.ts && bun run bench:graph"
run_step "07-accuracy-benchmark" bun x tsx scripts/accuracy-benchmark.mjs
run_step "08-conformance" bun x tsx scripts/conformance.mjs
run_step "09-osv-live-controls" bun run osv-controls
run_step "10-build-ui-quality-and-wiring" bash -c "bun run build && node scripts/check-ui-quality.mjs && bun run ui-wiring-check && bun x tsx scripts/check-contracts.mjs"
run_step "11-perf-baseline" bun run perf-baseline-cloud
run_step "12-load-test" bun run load-test
run_step "13-claims-check" bun run claims-check

if [ -d "data/real-models" ]; then
  run_step "14-host-real-model-tests" bash -c "bun run test:host && bun x tsx scripts/scan-real-model-fixtures.mjs"
else
  echo "SKIP [14-host-real-model-tests] data/real-models not present (max 100 MB/file, 1 GB total)"
fi

if [ "${SKIP_PLAYWRIGHT:-0}" != "1" ] && command -v playwright >/dev/null 2>&1; then
  run_step "15-playwright-e2e" bun x playwright test
else
  echo "SKIP [15-playwright-e2e]"
fi

if [ "${SKIP_LIGHTHOUSE:-0}" != "1" ] && command -v lhci >/dev/null 2>&1; then
  run_step "16-lighthouse-ci" lhci autorun --config=lighthouserc.json
else
  echo "SKIP [16-lighthouse-ci]"
fi

echo "ALL HOST VERIFICATION STEPS COMPLETED. Transcripts saved to ${OUT_DIR}"
