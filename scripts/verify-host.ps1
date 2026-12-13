<#
.SYNOPSIS
  Workstream 9.2 — Fail-Fast Windows Host Verification Kit for the platform.
.DESCRIPTION
  Runs sequential, fail-fast checks on the operator's native Windows host with
  the 8 local security engines installed, capturing raw transcripts and JSON
  evidence under evidence\host-runs\<timestamp>\.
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
  Write-Host "=== [$Name] ===" -ForegroundColor Cyan
  $LogPath = Join-Path $OutDir "$Name.log"
  $t0 = Get-Date
  cmd /c "$Command" 2>&1 | Tee-Object -FilePath $LogPath
  $code = $LASTEXITCODE
  $dur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
  if ($code -ne 0) {
    Write-Host "FAIL [$Name] exit=$code (${dur}s) — see $LogPath" -ForegroundColor Red
    exit $code
  }
  Write-Host "PASS [$Name] (${dur}s)" -ForegroundColor Green
}

Write-Host "Host Verification Kit output directory: $OutDir"

Invoke-Step "01-doctor" "npm run doctor"
Invoke-Step "02-build-and-typecheck" "npm run build && npm run lint"
Invoke-Step "03-unit-and-integration" "npx vitest run src/tests tests/qa tests/validation"
Invoke-Step "04-conformance" "npm run conformance"
Invoke-Step "05-osv-live-controls" "npm run osv-controls"
Invoke-Step "06-ui-wiring-and-contracts" "npm run ui-wiring-check && npx tsx scripts/check-contracts.mjs && node scripts/check-no-artex.mjs"
Invoke-Step "07-perf-baseline" "npm run perf-baseline-cloud"
Invoke-Step "08-load-test" "npm run load-test"
Invoke-Step "09-claims-check" "npm run claims-check"

if (Test-Path "data\real-models") {
  Invoke-Step "10-real-small-models" "npx tsx scripts/scan-real-model-fixtures.mjs"
} else {
  Write-Host "SKIP [10-real-small-models] data\real-models not present (max 100 MB/file, 1 GB total)" -ForegroundColor Yellow
}

if (-not $SkipPlaywright) {
  Invoke-Step "11-playwright-e2e" "npx playwright test"
}

if (-not $SkipLighthouse) {
  if (Get-Command lhci -ErrorAction SilentlyContinue) {
    Invoke-Step "12-lighthouse-ci" "lhci autorun --config=lighthouserc.json"
  } else {
    Write-Host "SKIP [12-lighthouse-ci] @lhci/cli not installed" -ForegroundColor Yellow
  }
}

Write-Host "ALL HOST VERIFICATION STEPS COMPLETED. Transcripts saved to $OutDir" -ForegroundColor Green
