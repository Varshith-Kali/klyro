# Clean-Room Windows Tool Reinstall Script (Workstream 1.4)
# Rebuilds isolated Python & Node scanner environments from reviewed lockfiles
# and reports exact disk footprint before and after installation.
[CmdletBinding()]
param(
  [string]$VenvRoot = (Join-Path (Split-Path -Parent $PSScriptRoot) ".venvs"),
  [switch]$CleanRebuild
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$LockDir = Join-Path $RootDir "tools\locks"

function Get-DirBytes([string]$PathToMeasure) {
  if (-not (Test-Path $PathToMeasure)) { return 0 }
  $sum = (Get-ChildItem -LiteralPath $PathToMeasure -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
  if ($null -eq $sum) { return 0 }
  return [int64]$sum
}

$beforeBytes = Get-DirBytes $VenvRoot
Write-Host "[tools] Disk footprint before install: $beforeBytes bytes"

if ($CleanRebuild -and (Test-Path $VenvRoot)) {
  Write-Host "[tools] Removing existing $VenvRoot for clean-room reinstall..."
  Remove-Item -LiteralPath $VenvRoot -Recurse -Force
}

New-Item -ItemType Directory -Path $VenvRoot -Force | Out-Null

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) { $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $pythonCmd) { throw "Python 3 is required on PATH." }

function Install-LockedVenv([string]$Name, [string]$LockFile) {
  $dir = Join-Path $VenvRoot $Name
  $py = Join-Path $dir "Scripts\python.exe"
  if (-not (Test-Path $py)) {
    & $pythonCmd.Source -m venv $dir
  }
  & $py -m pip install --quiet --upgrade pip
  $lockPath = Join-Path $LockDir $LockFile
  if ((Test-Path $lockPath) -and (Select-String -Path $lockPath -Pattern "--hash=sha256:" -Quiet)) {
    Write-Host "[tools] Installing $Name with strict --require-hashes from $LockFile"
    & $py -m pip install --quiet --no-deps --require-hashes -r $lockPath
  } else {
    throw "Hashed lockfile required for clean-room reinstall: $lockPath"
  }
}

Install-LockedVenv "venv-scan" "venv-scan.lock.txt"
Install-LockedVenv "venv-redteam" "venv-redteam.lock.txt"

$aibomRepo = "https://github.com/GenAI-Security-Project/aibom-generator.git"
$aibomDir = Join-Path (Join-Path $VenvRoot "src") "owasp-aibom-generator"
New-Item -ItemType Directory -Path (Split-Path -Parent $aibomDir) -Force | Out-Null
if (-not (Test-Path (Join-Path $aibomDir ".git"))) {
  git clone --no-checkout $aibomRepo $aibomDir
  if ($LASTEXITCODE -ne 0) { throw "Canonical OWASP AIBOM clone failed (exit=$LASTEXITCODE)" }
}
$actualOrigin = (& git -C $aibomDir remote get-url origin).Trim()
if ($actualOrigin -ne $aibomRepo) { throw "OWASP AIBOM origin mismatch: $actualOrigin" }
$pinnedAibom = (Get-Content -Raw (Join-Path $LockDir "owasp-aibom.commit")).Trim()
if ($pinnedAibom -notmatch '^[0-9a-f]{40}$') { throw "Invalid OWASP AIBOM commit lock: $pinnedAibom" }
git -C $aibomDir fetch --depth 1 origin $pinnedAibom
if ($LASTEXITCODE -ne 0) { throw "Locked OWASP AIBOM fetch failed (exit=$LASTEXITCODE)" }
git -C $aibomDir checkout --detach $pinnedAibom
if ($LASTEXITCODE -ne 0) { throw "Locked OWASP AIBOM checkout failed (exit=$LASTEXITCODE)" }
$actualAibom = (& git -C $aibomDir rev-parse HEAD).Trim()
if ($actualAibom -ne $pinnedAibom) { throw "OWASP AIBOM commit mismatch: expected $pinnedAibom, got $actualAibom" }
Copy-Item -LiteralPath (Join-Path $LockDir "aibom-generator.uv.lock") -Destination (Join-Path $aibomDir "uv.lock") -Force
$uvExe = Join-Path $RootDir ".tools\uv-0.13.15\Scripts\uv.exe"
if (-not (Test-Path -LiteralPath $uvExe)) { throw "Pinned uv missing; run scripts/setup-windows.ps1 first: $uvExe" }
$env:UV_PROJECT_ENVIRONMENT = Join-Path $VenvRoot "venv-aibom"
& $uvExe sync --project $aibomDir --locked --python $pythonCmd.Source
if ($LASTEXITCODE -ne 0) { throw "Hash-locked OWASP AIBOM environment sync failed (exit=$LASTEXITCODE)" }

$npmDir = Join-Path $VenvRoot "npm-tools"
New-Item -ItemType Directory -Path $npmDir -Force | Out-Null
$npmPkg = Join-Path $npmDir "package.json"
if (-not (Test-Path $npmPkg)) {
  '{"name":"platform-external-tools","private":true,"dependencies":{"@cdxgen/cdxgen":"13.9.0","promptfoo":"0.127.0"}}' | Set-Content -Path $npmPkg -Encoding UTF8
}
Copy-Item -Path (Join-Path $LockDir "npm-tools.package-lock.json") -Destination (Join-Path $npmDir "package-lock.json") -Force
$env:PROMPTFOO_DISABLE_TELEMETRY = "1"
npm --prefix $npmDir ci --ignore-scripts --no-audit --no-fund

$afterBytes = Get-DirBytes $VenvRoot
Write-Host "[tools] Disk footprint after install:  $afterBytes bytes (delta: $($afterBytes - $beforeBytes) bytes)"
