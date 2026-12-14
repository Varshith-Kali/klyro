param(
  [string]$RunDirectory = $env:EVIDENCE_RUN_DIR
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $RunDirectory) { throw "Set EVIDENCE_RUN_DIR to a private evidence/runs/<run> directory." }
$RunDirectory = if ([IO.Path]::IsPathRooted($RunDirectory)) {
  [IO.Path]::GetFullPath($RunDirectory)
} else {
  [IO.Path]::GetFullPath((Join-Path $repoRoot $RunDirectory))
}
$evidenceRoot = [IO.Path]::GetFullPath((Join-Path $repoRoot "evidence/runs"))
if (-not $RunDirectory.StartsWith($evidenceRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
  throw "Evidence output must be under evidence/runs/."
}
$envFile = Join-Path $repoRoot ".env.test"
if (-not (Test-Path -LiteralPath $envFile)) { throw "A fresh authenticated test instance is required (.env.test is missing)." }
$values = @{}
foreach ($line in Get-Content -LiteralPath $envFile) {
  $separator = $line.IndexOf("=")
  if ($separator -le 0) { continue }
  $values[$line.Substring(0, $separator)] = ConvertFrom-Json -InputObject $line.Substring($separator + 1)
}
$baseUri = [Uri]$values.TEST_INSTANCE_URL
$token = [string]$values.TEST_INSTANCE_TOKEN
if ($baseUri.Scheme -ne "http" -or $baseUri.Host -notin @("127.0.0.1", "localhost", "::1") -or -not $token) {
  throw "Benchmark target must be the authenticated loopback test instance."
}

New-Item -ItemType Directory -Path $RunDirectory -Force | Out-Null
$handler = [Net.Http.HttpClientHandler]::new()
$client = [Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(15)
$client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new("Bearer", $token)
$client.DefaultRequestHeaders.UserAgent.ParseAdd("platform-evidence-api-benchmark/1.0")

function Get-Json([string]$RelativePath) {
  $response = $client.GetAsync([Uri]::new($baseUri, $RelativePath)).GetAwaiter().GetResult()
  try {
    $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    if (-not $response.IsSuccessStatusCode) { throw "GET $RelativePath returned HTTP $([int]$response.StatusCode)." }
    return $content | ConvertFrom-Json
  } finally {
    $response.Dispose()
  }
}

try {
  $startedAtUtc = [DateTime]::UtcNow
  $scanPage = Get-Json "/api/scans"
  $scanIds = @($scanPage.scans | ForEach-Object { [string]$_.id } | Where-Object { $_ } | Select-Object -Unique)
  if ($scanIds.Count -lt 2) { throw "At least two real scans are required for a route-level diff benchmark; found $($scanIds.Count)." }
  $baseId = [Uri]::EscapeDataString($scanIds[0])
  $targetId = [Uri]::EscapeDataString($scanIds[1])
  $subjectId = [Uri]::EscapeDataString($scanIds[0])
  $routes = [ordered]@{
    findings = "/api/evidence/findings"
    coverage = "/api/evidence/coverage"
    diff = "/api/evidence/diff?base=$baseId&target=$targetId"
    relationships = "/api/evidence/relationships?subject_id=$subjectId"
  }
  $measurements = [ordered]@{}
  foreach ($name in $routes.Keys) {
    $path = $routes[$name]
    1..5 | ForEach-Object { $null = Get-Json $path }
    $samples = [Collections.Generic.List[double]]::new()
    $resultCount = 0
    for ($i = 0; $i -lt 30; $i++) {
      $watch = [Diagnostics.Stopwatch]::StartNew()
      $body = Get-Json $path
      $watch.Stop()
      $samples.Add([Math]::Round($watch.Elapsed.TotalMilliseconds, 4))
      $resultCount = switch ($name) {
        "findings" { @($body.findings).Count }
        "coverage" { @($body.artifacts).Count + @($body.gaps).Count }
        "diff" { @($body.changes).Count }
        "relationships" { @($body.relationships).Count }
      }
    }
    $ordered = @($samples | Sort-Object)
    $measurements[$name] = [ordered]@{
      route = $path
      sample_count = $samples.Count
      result_count = $resultCount
      client_round_trip_ms = @($samples)
      p50_ms = $ordered[14]
      p95_ms = $ordered[28]
      p99_ms = $ordered[29]
      max_ms = $ordered[29]
    }
  }
  $totalMemoryBytes = $null
  try { $totalMemoryBytes = [long](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory } catch { }
  $report = [ordered]@{
    evidence_class = "REAL_TOOL"
    data_class = "REAL_APP_REAL_SCAN_RECORDS"
    started_at_utc = $startedAtUtc.ToString("o")
    finished_at_utc = [DateTime]::UtcNow.ToString("o")
    host = [ordered]@{
      os = [Environment]::OSVersion.VersionString
      powershell = $PSVersionTable.PSVersion.ToString()
      dotnet = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
      logical_processors = [Environment]::ProcessorCount
      total_memory_bytes = $totalMemoryBytes
    }
    timing_method = "Windows PowerShell .NET HttpClient Stopwatch measured outside the Node platform process"
    scope = "Authenticated loopback HTTP route round-trip, including HTTP, auth middleware, serialization, and SQL; not a database-only query timer. Five warmups and 30 measured samples per route."
    sample_scan_ids = @($scanIds[0], $scanIds[1])
    measurements = $measurements
  }
  $outputPath = Join-Path $RunDirectory "evidence-api-benchmark.json"
  $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $outputPath -Encoding utf8
  $report | ConvertTo-Json -Depth 8
  Write-Host "REPORT=$outputPath"
} finally {
  $client.Dispose()
  $handler.Dispose()
}
