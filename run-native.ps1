#!/usr/bin/env pwsh
# Native Windows launcher for the platform.
# Launch the full native installation or a local preview with built-in tools.
param([switch]$QuickStart, [switch]$ModelSecurity)
if ($QuickStart -and $ModelSecurity) { throw "Choose one launch profile." }

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Port = if ($env:PORT) { $env:PORT } else { "3000" }
$env:PORT = $Port
$env:PROMPTFOO_DISABLE_TELEMETRY = "1"

Write-Host "=== Platform Native Preflight (Windows) ===" -ForegroundColor Cyan

# Use repository-pinned runtimes when present.
$pinnedNodeHome = Join-Path $PSScriptRoot ".tools\node-v24.24.0\node-v24.24.0-win-x64"
$pinnedNodeExe = Join-Path $pinnedNodeHome "node.exe"
$pinnedBunExe = Join-Path $PSScriptRoot ".tools\bun-1.4.5\bin\bun.exe"
if ($QuickStart) {
  $env:HOST = "127.0.0.1"
  if (-not ((Test-Path -LiteralPath $pinnedNodeExe) -and (Test-Path -LiteralPath $pinnedBunExe))) {
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot "scripts/setup-windows.ps1") -RuntimeOnly
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
}
if (Test-Path -LiteralPath $pinnedNodeExe) {
  & (Join-Path $PSScriptRoot 'scripts/verify-node.ps1') -NodeExe $pinnedNodeExe
  $env:PATH = "$pinnedNodeHome;$env:PATH"
}
if (Test-Path -LiteralPath $pinnedBunExe) {
  & (Join-Path $PSScriptRoot 'scripts/verify-bun.ps1') -BunExe $pinnedBunExe
  $env:PATH = "$(Split-Path -Parent $pinnedBunExe);$env:PATH"
}
$nodeVersion = (& node --version).Trim()
Write-Host "Node.js $nodeVersion"
& node scripts/require-node.mjs
if ($LASTEXITCODE -ne 0) {
  Write-Error "Unsupported Node.js version $nodeVersion. Expected >=24.24.0 <25. Run scripts/setup-windows.ps1."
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

if ($QuickStart) {
  Write-Host "Local preview uses built-in tools. System Health shows which optional engines are installed."
} else {
  $profileName = if ($ModelSecurity) { "model-security" } else { "full" }
  & node --import tsx scripts/doctor-native.mjs --port=$Port --profile=$profileName
  if ($LASTEXITCODE -ne 0) {
    Write-Error "Native doctor engine gate failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
  }
}

Write-Host "Building production frontend bundle..."
& $bunCommand run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Starting the platform natively on http://127.0.0.1:$Port ..." -ForegroundColor Green
$env:NODE_ENV = "production"
& node --import tsx server.ts
exit $LASTEXITCODE
