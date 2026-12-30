# Clean-Room Windows Tool Reinstall Script (Workstream 1.4)
# Rebuilds isolated Python & Node scanner environments from reviewed lockfiles
# and reports exact disk footprint before and after installation.
[CmdletBinding()]
param(
  [string]$VenvRoot = (Join-Path (Split-Path -Parent $PSScriptRoot) ".venvs"),
  [switch]$CleanRebuild,
  [switch]$RebuildScanEnvironment,
  [switch]$ScanOnly,
  [string]$Wheelhouse,
  [string]$PythonPath
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$LockDir = Join-Path $RootDir "tools\locks"
$pinnedNodeHome = Join-Path $RootDir ".tools\node-v24.24.0\node-v24.24.0-win-x64"
if (Test-Path -LiteralPath (Join-Path $pinnedNodeHome 'node.exe')) {
  & (Join-Path $RootDir 'scripts/verify-node.ps1') -NodeExe (Join-Path $pinnedNodeHome 'node.exe')
  $env:PATH = "$pinnedNodeHome;$env:PATH"
}
& node (Join-Path $RootDir 'scripts/require-node.mjs')
if ($LASTEXITCODE -ne 0) { throw "Unsupported Node.js runtime" }
$VenvRoot = [IO.Path]::GetFullPath($VenvRoot)
$workspacePrefix = [IO.Path]::GetFullPath($RootDir).TrimEnd('\') + '\'
if (-not $VenvRoot.StartsWith($workspacePrefix, [StringComparison]::OrdinalIgnoreCase)) {
  throw "Tool environments must remain inside the project workspace: $VenvRoot"
}
if ((Test-Path -LiteralPath $VenvRoot) -and ((Get-Item -LiteralPath $VenvRoot).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw "Refusing to provision or delete a linked environment directory: $VenvRoot"
}
$uvExe = Join-Path $RootDir ".tools\uv-0.13.15\Scripts\uv.exe"
if (-not (Test-Path -LiteralPath $uvExe)) { throw "Run scripts/setup-windows.ps1 first to install pinned uv." }
if (-not $PythonPath) {
  $PythonPath = (& $uvExe python find 3.11).Trim()
  if ($LASTEXITCODE -ne 0) { throw "Python 3.11 is required; install it using pinned uv python install 3.11." }
}
& $PythonPath -c "import sys; assert sys.version_info[:2] == (3, 11), 'Python 3.11 required for the shared ModelScan environment'; print(sys.version)"
if ($LASTEXITCODE -ne 0) { throw "Unsupported scanner Python: $PythonPath" }

function Get-DirBytes([string]$PathToMeasure) {
  if (-not (Test-Path $PathToMeasure)) { return 0 }
  $sum = (Get-ChildItem -LiteralPath $PathToMeasure -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
  if ($null -eq $sum) { return 0 }
  return [int64]$sum
}

$beforeBytes = Get-DirBytes $VenvRoot
Write-Host "[tools] Disk footprint before install: $beforeBytes bytes"

if ($CleanRebuild -and (Test-Path $VenvRoot)) {
  $canonicalVenvRoot = [IO.Path]::GetFullPath((Join-Path $RootDir ".venvs"))
  if ($VenvRoot -ne $canonicalVenvRoot) { throw "CleanRebuild only supports the project-owned .venvs directory." }
  if (Get-ChildItem -LiteralPath $VenvRoot -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1) {
    throw "Refusing recursive cleanup of an environment containing directory links."
  }
  Write-Host "[tools] Removing existing $VenvRoot for clean-room reinstall..."
  Remove-Item -LiteralPath $VenvRoot -Recurse -Force
}

New-Item -ItemType Directory -Path $VenvRoot -Force | Out-Null

$pythonCmd = Get-Command $PythonPath -ErrorAction Stop

function Install-LockedVenv([string]$Name, [string]$LockFile, [string]$Interpreter = $pythonCmd.Source) {
  $dir = Join-Path $VenvRoot $Name
  $py = Join-Path $dir "Scripts\python.exe"
  if ($Name -eq "venv-scan" -and $RebuildScanEnvironment -and (Test-Path -LiteralPath $dir)) {
    $backupDir = $dir + "-backup-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ")
    foreach ($targetPath in @($dir, $backupDir)) {
      if (-not ([IO.Path]::GetFullPath($targetPath)).StartsWith($workspacePrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Environment backup would leave the workspace." }
    }
    if ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing to move a linked scanner environment." }
    Move-Item -LiteralPath $dir -Destination $backupDir -ErrorAction Stop
    Write-Host "[tools] Previous scanner environment preserved at $backupDir"
  }
  if (-not (Test-Path $py)) {
    & $uvExe venv --python $Interpreter $dir
    if ($LASTEXITCODE -ne 0) { throw "Environment creation failed: $Name" }
  }
  if ($Name -eq "venv-scan") {
    & $py -c "import sys; assert sys.version_info[:2] == (3, 11), 'Existing scanner environment needs rebuilding with Python 3.11'; print(sys.version)"
  } elseif ($Name -eq "venv-redteam") {
    & $py -c "import sys; assert sys.version_info >= (3, 12), 'Garak dependencies require Python 3.12 or newer'; print(sys.version)"
  } else {
    & $py -c "import sys; assert sys.version_info >= (3, 11), 'Python >=3.11 is required'; print(sys.version)"
  }
  if ($LASTEXITCODE -ne 0) { throw "Unsupported Python in $Name; back it up and recreate it." }
  $lockPath = Join-Path $LockDir $LockFile
  if ((Test-Path $lockPath) -and (Select-String -Path $lockPath -Pattern "--hash=sha256:" -Quiet)) {
    Write-Host "[tools] Installing $Name with strict --require-hashes from $LockFile"
    if ($Wheelhouse -and $Name -eq "venv-scan") {
      & $uvExe pip install --python $py --no-deps --require-hashes --no-index --find-links $Wheelhouse -r $lockPath
    } else {
      if ($Name -eq "venv-scan") {
        & $uvExe pip install --python $py --no-deps --require-hashes --torch-backend cpu -r $lockPath
      } else {
        & $uvExe pip install --python $py --no-deps --require-hashes -r $lockPath
      }
    }
    if ($LASTEXITCODE -ne 0) { throw "Locked package install failed: $Name" }
  } else {
    throw "Hashed lockfile required for clean-room reinstall: $lockPath"
  }
}

Install-LockedVenv "venv-scan" "venv-scan.lock.txt"
Install-LockedVenv "picklescan" "picklescan.lock.txt"
if ($ScanOnly) { Write-Host "[tools] Scanner environment installation completed."; exit 0 }
$garakInterpreter = (& $uvExe python find 3.12 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not $garakInterpreter) { throw "Run scripts/setup-windows.ps1 to provision the isolated Garak Python 3.12 interpreter." }
Install-LockedVenv "venv-redteam" "venv-redteam.lock.txt" $garakInterpreter
& $uvExe pip check --python (Join-Path $VenvRoot 'venv-redteam/Scripts/python.exe')
if ($LASTEXITCODE -ne 0) { throw "Garak's locked environment has incompatible or missing dependencies." }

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
& $pythonCmd.Source (Join-Path $RootDir "tools\aibom-dependency-overlay.py") $aibomDir
if ($LASTEXITCODE -ne 0) { throw "Reviewed OWASP AIBOM packaging overlay failed" }
Copy-Item -LiteralPath (Join-Path $LockDir "aibom-generator.uv.lock") -Destination (Join-Path $aibomDir "uv.lock") -Force
$uvExe = Join-Path $RootDir ".tools\uv-0.13.15\Scripts\uv.exe"
if (-not (Test-Path -LiteralPath $uvExe)) { throw "Pinned uv missing; run scripts/setup-windows.ps1 first: $uvExe" }
$env:UV_PROJECT_ENVIRONMENT = Join-Path $VenvRoot "venv-aibom"
& $uvExe sync --project $aibomDir --locked --python $pythonCmd.Source
if ($LASTEXITCODE -ne 0) { throw "Hash-locked OWASP AIBOM environment sync failed (exit=$LASTEXITCODE)" }

$npmDir = Join-Path $VenvRoot "npm-tools"
New-Item -ItemType Directory -Path $npmDir -Force | Out-Null
$npmPkg = Join-Path $npmDir "package.json"
Copy-Item -LiteralPath (Join-Path $RootDir "tools\npm-tools.package.json") -Destination $npmPkg -Force
Copy-Item -Path (Join-Path $LockDir "npm-tools.package-lock.json") -Destination (Join-Path $npmDir "package-lock.json") -Force
$env:PROMPTFOO_DISABLE_TELEMETRY = "1"
npm --prefix $npmDir ci --ignore-scripts --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { throw "Locked npm tool installation failed." }

$afterBytes = Get-DirBytes $VenvRoot
Write-Host "[tools] Disk footprint after install:  $afterBytes bytes (delta: $($afterBytes - $beforeBytes) bytes)"
