# Extracted bun-windows-x64/bun.exe from the verified Bun 1.4.5 release.
param([Parameter(Mandatory)][string]$BunExe)
if ((Get-FileHash -LiteralPath $BunExe -Algorithm SHA256 -ErrorAction Stop).Hash -ne 'e06ad0864463c68892ae71a2a64af7eae1585cac5dd9b80bc042f45605587cb1') {
  throw 'Pinned Bun executable failed verification. Restore the official Bun 1.4.5 Windows x64 binary.'
}
