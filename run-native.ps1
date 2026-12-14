#!/usr/bin/env pwsh
# Native Windows launcher for the platform.
# Mirrors run-native.sh preflight, single-lockfile install, doctor gate, build, and startup.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Port = if ($env:PORT) { $env:PORT } else { "3000" }
$env:PORT = $Port
$env:PROMPTFOO_DISABLE_TELEMETRY = "1"

Write-Host "=== Platform Native Preflight (Windows) ===" -ForegroundColor Cyan

# Use repository-pinned Node.js when present, otherwise verify system Node >= 22.15 < 25
$pinnedNodeHome = Join-Path $PSScriptRoot ".tools\node-v24.24.0\node-v24.24.0-win-x64"
$pinnedNodeExe = Join-Path $pinnedNodeHome "node.exe"
if (Test-Path -LiteralPath $pinnedNodeExe) {
  $env:PATH = "$pinnedNodeHome;$env:PATH"
}
$pinnedBunExe = Join-Path $PSScriptRoot ".tools\bun-1.4.5\bin\bun.exe"
if (Test-Path -LiteralPath $pinnedBunExe) {
  $env:PATH = "$(Split-Path -Parent $pinnedBunExe);$env:PATH"
}
$nodeVersion = (& node --version).Trim()
Write-Host "Node.js $nodeVersion"
if (-not ($nodeVersion -match '^v24\.(\d+)\.') -or [int]$Matches[1] -lt 15) {
  Write-Error "Unsupported Node.js version $nodeVersion. Expected >=24.15.0 <25. Run scripts/setup-windows.ps1."
  exit 1
}

# Single-lockfile check
& node scripts/check-single-lockfile.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$bunCommand = if (Test-Path -LiteralPath $pinnedBunExe) { $pinnedBunExe } else { (Get-Command bun -ErrorAction SilentlyContinue).Source }
if (-not $bunCommand) { Write-Error "Bun 1.4.5 is required to use bun.lock. Run scripts/setup-windows.ps1."; exit 1 }
if (-not (Test-Path (Join-Path $PSScriptRoot "node_modules"))) {
  Write-Host "Installing dependencies from bun.lock with Bun $(& $bunCommand --version)..."
  & $bunCommand install --frozen-lockfile
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& node --import tsx scripts/doctor-native.mjs --port=$Port
if ($LASTEXITCODE -ne 0) {
  Write-Error "Native doctor engine gate failed with exit code $LASTEXITCODE"
  exit $LASTEXITCODE
}

Write-Host "Building production frontend bundle..."
& $bunCommand run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Starting the platform natively on http://127.0.0.1:$Port ..." -ForegroundColor Green
$env:NODE_ENV = "production"
& node --import tsx server.ts
