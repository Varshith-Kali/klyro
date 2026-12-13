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
$NodeBin = Join-Path (Get-Location) ".tools\node-v24.24.0\node-v24.24.0-win-x64"
$BunBin = Join-Path (Get-Location) ".tools\bun-1.4.5\bin"
if (-not (Test-Path (Join-Path $NodeBin "node.exe"))) { throw "Pinned Node 24.24.0 is missing. Run scripts/setup-windows.ps1 first." }
if (-not (Test-Path (Join-Path $BunBin "bun.exe"))) { throw "Pinned Bun 1.4.5 is missing. Run scripts/setup-windows.ps1 first." }
$env:PATH = "$NodeBin;$BunBin;$env:PATH"
Write-Host "Node: $(node --version); Bun: $(bun --version)"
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

Invoke-Step "01-lockfile-and-secrets" "bun run check:lockfile && bun run check:secrets && bun run check:doc-commands"
Invoke-Step "01a-scanner-input-no-load-guard" "python scripts/check-no-model-load.py"
Invoke-Step "02-doctor" "bun run doctor"
Invoke-Step "03-code-quality-and-typecheck" "bun run check:quality && bun run lint"
Invoke-Step "04-unit-integration-security" "bun run test"
Invoke-Step "05-mutation-testing" "bun run test:mutation"
Invoke-Step "06-graph-audit-and-scale" "bun x vitest run src/tests/graph_audit.test.ts && bun run bench:graph"
Invoke-Step "07-accuracy-benchmark" "bun x tsx scripts/accuracy-benchmark.mjs"
Invoke-Step "08-conformance" "bun x tsx scripts/conformance.mjs"
Invoke-Step "09-osv-live-controls" "bun run osv-controls"
Invoke-Step "10-build-ui-quality-and-wiring" "bun run build && node scripts/check-ui-quality.mjs && bun run ui-wiring-check && bun x tsx scripts/check-contracts.mjs"
Invoke-Step "11-perf-baseline" "bun run perf-baseline-cloud"
Invoke-Step "12-load-test" "bun run load-test"
Invoke-Step "13-claims-check" "bun run claims-check"

if (Test-Path "data\real-models") {
  Invoke-Step "14-host-real-model-tests" "bun run test:host && bun x tsx scripts/scan-real-model-fixtures.mjs"
} else {
  Write-Host "SKIP [14-host-real-model-tests] data\real-models not present (max 100 MB/file, 1 GB total)" -ForegroundColor Yellow
}

if (-not $SkipPlaywright) {
  Invoke-Step "15-playwright-e2e" "bun x playwright test"
}

if (-not $SkipLighthouse) {
  if (Get-Command lhci -ErrorAction SilentlyContinue) {
    Invoke-Step "16-lighthouse-ci" "lhci autorun --config=lighthouserc.json"
  } else {
    Write-Host "SKIP [16-lighthouse-ci] @lhci/cli not installed" -ForegroundColor Yellow
  }
}

Write-Host "ALL HOST VERIFICATION STEPS COMPLETED. Transcripts saved to $OutDir" -ForegroundColor Green
