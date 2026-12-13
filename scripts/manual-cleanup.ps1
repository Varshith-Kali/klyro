[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param([switch]$Execute)

# Conservative manual cleanup for the two known obsolete project-only targets.
# Dry-run is the default. This script never touches Docker, WSL, active runtimes,
# the portable PostgreSQL instance, unknown venvs, data, or evidence.
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$targets = @(
  '.tools\node-v22.23.5',
  '.venvs\phase1-probe'
)

function Get-ByteCount([string]$Root) {
  if (-not (Test-Path -LiteralPath $Root)) { return [int64]0 }
  $sum = (Get-ChildItem -LiteralPath $Root -File -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
  if ($null -eq $sum) { return [int64]0 }
  return [int64]$sum
}

$plan = @()
foreach ($relative in $targets) {
  $candidate = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $relative))
  if (-not $candidate.StartsWith($repoRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing path outside repository: $candidate"
  }
  if (Test-Path -LiteralPath $candidate) {
    $item = Get-Item -LiteralPath $candidate -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing reparse point: $candidate" }
    $plan += [pscustomobject]@{ Path = $candidate; Bytes = (Get-ByteCount $candidate); Action = if ($Execute) { 'DELETE' } else { 'WOULD_DELETE' } }
  } else {
    $plan += [pscustomobject]@{ Path = $candidate; Bytes = 0; Action = 'ABSENT' }
  }
}

$plan | Format-Table -AutoSize
$total = ($plan | Measure-Object -Property Bytes -Sum).Sum
Write-Output "TOTAL_CANDIDATE_BYTES=$total"

$protectedRoots = @('.tools', '.venvs')
$protected = foreach ($relativeRoot in $protectedRoots) {
  $absoluteRoot = Join-Path $repoRoot $relativeRoot
  if (Test-Path -LiteralPath $absoluteRoot) {
    Get-ChildItem -LiteralPath $absoluteRoot -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_.FullName -notin $plan.Path) {
        [pscustomobject]@{ Path = $_.FullName; Bytes = (Get-ByteCount $_.FullName); Action = 'RETAIN_NOT_AN_APPROVED_TARGET' }
      }
    }
  }
}
if ($protected) {
  Write-Output 'Protected project tool directories (never removed by this script):'
  $protected | Format-Table -AutoSize
}
Write-Output "EXECUTE=$([bool]$Execute)"
if (-not $Execute) {
  Write-Output 'DRY_RUN_ONLY: review this exact target list, then rerun with -Execute to remove only these obsolete paths.'
  exit 0
}

foreach ($entry in $plan | Where-Object Action -eq 'DELETE') {
  if ($PSCmdlet.ShouldProcess($entry.Path, 'Permanently remove obsolete project-local environment')) {
    Remove-Item -LiteralPath $entry.Path -Recurse -Force
    Write-Output "REMOVED=$($entry.Path);BYTES=$($entry.Bytes)"
  }
}
