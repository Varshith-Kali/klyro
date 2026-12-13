#!/usr/bin/env pwsh
# Native Windows launcher. Uses the repository-pinned Node runtime.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Port = if ($env:PORT) { $env:PORT } else { "3000" }
$env:PORT = $Port
$env:PROMPTFOO_DISABLE_TELEMETRY = "1"

Write-Host "=== WARDEN Native Preflight (Windows) ===" -ForegroundColor Cyan
$nodeHome = Join-Path $PSScriptRoot '.tools\node-v24.24.0\node-v24.24.0-win-x64'
$nodeExe = Join-Path $nodeHome 'node.exe'
if (-not (Test-Path -LiteralPath $nodeExe)) {
  Write-Error "Pinned Node.js v24.24.0 is missing at $nodeExe. Run scripts/setup-windows.ps1 to prepare the native toolchain."
  exit 1
}
$env:PATH = "$nodeHome;$env:PATH"
$nodeVersion = (& $nodeExe --version).Trim()
if ($nodeVersion -ne 'v24.24.0') { Write-Error "Expected pinned Node.js v24.24.0, found $nodeVersion"; exit 1 }
Write-Host "Node.js $nodeVersion"

if (-not (Test-Path (Join-Path $PSScriptRoot "node_modules"))) {
  $OfflineNpm = Join-Path $PSScriptRoot "offline\npm-cache"
  if (Test-Path $OfflineNpm) {
    Write-Host "Installing Node dependencies from offline cache..."
    & npm ci --prefer-offline --cache $OfflineNpm --no-audit --no-fund
  } else {
    Write-Host "Installing Node dependencies..."
    & npm ci --no-audit --no-fund
  }
}

& npm.cmd run doctor -- --port=$Port
if ($LASTEXITCODE -ne 0) { Write-Error "Native doctor engine gate failed with exit code $LASTEXITCODE"; exit $LASTEXITCODE }

Write-Host "Building production frontend bundle..."
  & npm.cmd run build

Write-Host "Starting WARDEN natively on http://127.0.0.1:$Port ..." -ForegroundColor Green
$env:NODE_ENV = 'production'
& npm.cmd exec -- tsx server.ts
