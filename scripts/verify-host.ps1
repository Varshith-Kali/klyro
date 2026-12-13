<#
.SYNOPSIS
  Fail-Fast Windows Host Verification Kit for the platform.
.DESCRIPTION
  Runs sequential, fail-fast checks on the operator's native Windows host with
  the local security engines installed, capturing raw transcripts and JSON
  evidence under evidence\host-runs\<timestamp>\.
  Prints the failing command and last 40 log lines immediately on first error.
  Disk discipline: never downloads large models (>100 MB/file or >1 GB total).
#>
param(
  [switch]$SkipPlaywright,
  [switch]$SkipLighthouse
)

$ErrorActionPreference = "Stop"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$OutDir = Join-Path (Get-Location) "evidence\host-runs\$Stamp"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Invoke-Step {
  param([string]$Name, [string]$Command)
  Write-Host "=== [$Name] $Command ===" -ForegroundColor Cyan
  $LogPath = Join-Path $OutDir "$Name.log"
  $t0 = Get-Date
  cmd /c "$Command" 2>&1 | Tee-Object -FilePath $LogPath
  $code = $LASTEXITCODE
  $dur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
  if ($code -ne 0) {
    Write-Host "FAIL [$Name] exit=$code (${dur}s) — command: $Command" -ForegroundColor Red
    Write-Host "--- Log tail ($LogPath) ---" -ForegroundColor Yellow
    if (Test-Path $LogPath) { Get-Content -Path $LogPath -Tail 40 }
    exit $code
  }
  Write-Host "PASS [$Name] (${dur}s)" -ForegroundColor Green
}

Write-Host "Host Verification Kit output directory: $OutDir"

Invoke-Step "01-lockfile-and-secrets" "npm run check:lockfile && npm run check:secrets && npm run check:doc-commands"
Invoke-Step "02-doctor" "npm run doctor"
Invoke-Step "03-code-quality-and-typecheck" "npm run check:quality && npm run lint"
Invoke-Step "04-unit-integration-security" "npm test"
Invoke-Step "05-mutation-testing" "npm run test:mutation"
Invoke-Step "06-graph-audit-and-scale" "npx vitest run src/tests/graph_audit.test.ts && npm run bench:graph"
Invoke-Step "07-accuracy-benchmark" "npx tsx scripts/accuracy-benchmark.mjs"
Invoke-Step "08-conformance" "npx tsx scripts/conformance.mjs"
Invoke-Step "09-osv-live-controls" "npm run osv-controls"
Invoke-Step "10-build-ui-quality-and-wiring" "npm run build && node scripts/check-ui-quality.mjs && npm run ui-wiring-check && npx tsx scripts/check-contracts.mjs"
Invoke-Step "11-perf-baseline" "npm run perf-baseline-cloud"
Invoke-Step "12-load-test" "npm run load-test"
Invoke-Step "13-claims-check" "npm run claims-check"

if (Test-Path "data\real-models") {
  Invoke-Step "14-host-real-model-tests" "npm run test:host && npx tsx scripts/scan-real-model-fixtures.mjs"
} else {
  Write-Host "SKIP [14-host-real-model-tests] data\real-models not present (max 100 MB/file, 1 GB total)" -ForegroundColor Yellow
}

if (-not $SkipPlaywright) {
  Invoke-Step "15-playwright-e2e" "npx playwright test"
}

if (-not $SkipLighthouse) {
  if (Get-Command lhci -ErrorAction SilentlyContinue) {
    Invoke-Step "16-lighthouse-ci" "lhci autorun --config=lighthouserc.json"
  } else {
    Write-Host "SKIP [16-lighthouse-ci] @lhci/cli not installed" -ForegroundColor Yellow
  }
}

Write-Host "ALL HOST VERIFICATION STEPS COMPLETED. Transcripts saved to $OutDir" -ForegroundColor Green
