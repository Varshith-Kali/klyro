param(
  [string]$RunDirectory = "evidence/runs/20261213T0019",
  [switch]$RuntimeOnly
)

$ErrorActionPreference = 'Continue'
$script:setupFailed = $false
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$runPath = Join-Path $repoRoot $RunDirectory
New-Item -ItemType Directory -Path $runPath -Force | Out-Null
Start-Transcript -Path (Join-Path $runPath 'phase1-setup.raw.txt') -Force | Out-Null

Write-Output "MACHINE=$([System.Runtime.InteropServices.RuntimeInformation]::OSDescription)"
Write-Output "PROCESSOR=$((Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name))"
Write-Output "LOGICAL_CPUS=$((Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors)"
Write-Output "PHYSICAL_MEMORY_BYTES=$((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory)"

function Invoke-Logged([string]$Label, [scriptblock]$Action) {
  Write-Output "=== $Label ==="
  try {
    $global:LASTEXITCODE = 0
    & $Action
    $code = $global:LASTEXITCODE
    Write-Output "EXIT_CODE=$code"
  } catch {
    Write-Output "ERROR=$($_.Exception.Message)"
    $code = 1
  }
  Write-Output "EXIT_CODE=$code"
  if ($code -ne 0) { $script:setupFailed = $true }
}

# Pin the supported Node 24 patch. It includes native zstd and
# satisfies cdxgen 13.12.0's published Node >=24 engine requirement.
$nodeVersion = 'v24.24.0'
$nodeZip = "node-$nodeVersion-win-x64.zip"
$nodeUrl = "https://nodejs.org/dist/$nodeVersion/$nodeZip"
$shaUrl = "https://nodejs.org/dist/$nodeVersion/SHASUMS256.txt"
$toolsRoot = Join-Path $repoRoot '.tools'
$nodeHome = Join-Path $toolsRoot "node-$nodeVersion"
$downloadRoot = Join-Path $toolsRoot 'downloads'
New-Item -ItemType Directory -Path $downloadRoot -Force | Out-Null
$zipPath = Join-Path $downloadRoot $nodeZip

Invoke-Logged 'Pinned Node.js 24.24.0 archive download and official checksum verification' {
  $nodeBin = Join-Path $nodeHome "node-$nodeVersion-win-x64"
  if (-not (Test-Path (Join-Path $nodeBin 'node.exe'))) {
    Invoke-WebRequest -UseBasicParsing -Uri $nodeUrl -OutFile $zipPath
    $sumText = (Invoke-WebRequest -UseBasicParsing -Uri $shaUrl).Content
    $match = [regex]::Match($sumText, "(?m)^([0-9a-fA-F]{64})\s+$([regex]::Escape($nodeZip))$")
    if (-not $match.Success) { throw "Official checksum entry missing for $nodeZip" }
    $expected = $match.Groups[1].Value.ToLowerInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "Node archive SHA-256 mismatch: expected $expected actual $actual" }
    New-Item -ItemType Directory -Path $nodeHome -Force | Out-Null
    Expand-Archive -LiteralPath $zipPath -DestinationPath $nodeHome -Force
    Write-Output "NODE_ARCHIVE_SHA256=$actual"
  } else { Write-Output 'NODE_ARCHIVE_SHA256=verified on prior invocation; extracted binary exists' }
  $env:PATH = "$nodeBin;$env:PATH"
  node --version
  npm --version
  Write-Output "NODE_HOME=$nodeHome"
}

$bunVersion = '1.4.5'
$bunRoot = Join-Path $toolsRoot "bun-$bunVersion"
$bunExe = Join-Path $bunRoot 'bin\bun.exe'
$bunInstaller = Join-Path $downloadRoot 'bun-install.ps1'
Invoke-Logged "Pinned Bun $bunVersion native install" {
  if (-not (Test-Path -LiteralPath $bunExe)) {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://bun.sh/install.ps1' -OutFile $bunInstaller
    $env:BUN_INSTALL = $bunRoot
    & $bunInstaller -Version $bunVersion -NoPathUpdate -NoRegisterInstallation -NoCompletions
  }
  if (-not (Test-Path -LiteralPath $bunExe)) { throw "Pinned Bun executable was not created at $bunExe" }
  $actualBun = (& $bunExe --version).Trim()
  if ($actualBun -ne $bunVersion) { throw "Expected Bun $bunVersion, found $actualBun" }
  $env:PATH = "$(Split-Path -Parent $bunExe);$env:PATH"
  Write-Output "BUN_HOME=$bunRoot"
  Write-Output "BUN_VERSION=$actualBun"
}

if ($RuntimeOnly) {
  Stop-Transcript | Out-Null
  if ($script:setupFailed) { exit 1 }
  exit 0
}

# uv is isolated in the project tools directory and hash-locked. It applies the
# committed OWASP AIBOM uv.lock without changing the user's Python installation.
$uvEnv = Join-Path $toolsRoot 'uv-0.13.15'
$uvExe = Join-Path $uvEnv 'Scripts\uv.exe'
Invoke-Logged 'Pinned uv 0.13.15 native install' {
  if (-not (Test-Path -LiteralPath $uvExe)) {
    $python = Get-Command python -ErrorAction Stop
    & $python.Source -m venv $uvEnv
    if ($LASTEXITCODE -ne 0) { throw "Failed to create isolated uv environment (exit=$LASTEXITCODE)" }
    $uvPython = Join-Path $uvEnv 'Scripts\python.exe'
    & $uvPython -m pip install --disable-pip-version-check --require-hashes -r (Join-Path $repoRoot 'tools\locks\uv.lock.txt')
    if ($LASTEXITCODE -ne 0) { throw "Failed to install hash-locked uv (exit=$LASTEXITCODE)" }
  }
  $actualUv = (& $uvExe --version).Trim()
  if ($actualUv -notmatch '^uv 0\.13\.15(?:\s|$)') { throw "Expected uv 0.13.15, found $actualUv" }
  Write-Output "UV_HOME=$uvEnv"
  Write-Output "UV_VERSION=$actualUv"
}

Write-Output 'Rust toolchain: NOT_INSTALLED (optional; no measured speedup justifies it)'
Invoke-Logged 'Supported scanner Python 3.11' {
  & $uvExe python install 3.11
  if ($LASTEXITCODE -ne 0) { throw "Unable to install supported scanner Python 3.11." }
  & $uvExe python find 3.11
  if ($LASTEXITCODE -ne 0) { throw "Supported scanner Python could not be located." }
}

Invoke-Logged 'Supported Garak Python 3.12' {
  & $uvExe python install 3.12
  if ($LASTEXITCODE -ne 0) { throw "Unable to install supported Garak Python 3.12." }
}

Invoke-Logged 'Post-setup probes' {
  where.exe node
  node --version
  npm --version
  python --version
  where.exe rustc
  if (Get-Command rustc -ErrorAction SilentlyContinue) { rustc --version; cargo --version } else { Write-Output 'RUST=NOT_INSTALLED' }
}

Stop-Transcript | Out-Null
if ($script:setupFailed) { exit 1 }
