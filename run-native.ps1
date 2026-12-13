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
$nodeVersion = (& node --version).Trim()
Write-Host "Node.js $nodeVersion"
if (-not ($nodeVersion -match '^v(22|23|24)\.')) {
  Write-Error "Unsupported Node.js version $nodeVersion. Expected >=22.15.0 <25. Run scripts/setup-windows.ps1."
  exit 1
}

# Single-lockfile check
& node scripts/check-single-lockfile.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not (Test-Path (Join-Path $PSScriptRoot "node_modules"))) {
  if ((Test-Path (Join-Path $PSScriptRoot "bun.lock")) -and (Get-Command bun -ErrorAction SilentlyContinue)) {
    Write-Host "Installing dependencies from bun.lock..."
    & bun install --frozen-lockfile
  } elseif (Test-Path (Join-Path $PSScriptRoot "package-lock.json")) {
    Write-Host "Installing dependencies from package-lock.json..."
    & npm ci --no-audit --no-fund
  } else {
    Write-Host "Installing dependencies via npm..."
    & npm install --no-audit --no-fund
  }
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& npm.cmd run doctor -- --port=$Port
if ($LASTEXITCODE -ne 0) {
  Write-Error "Native doctor engine gate failed with exit code $LASTEXITCODE"
  exit $LASTEXITCODE
}

Write-Host "Building production frontend bundle..."
& npm.cmd run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Starting the platform natively on http://127.0.0.1:$Port ..." -ForegroundColor Green
$env:NODE_ENV = "production"
& npm.cmd exec -- tsx server.ts
