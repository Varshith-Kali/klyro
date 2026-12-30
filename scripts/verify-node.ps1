# Official v24.24.0 SHASUMS256.txt entry for win-x64/node.exe.
param([Parameter(Mandatory)][string]$NodeExe)
$expectedNodeHash = '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e'
$actualNodeHash = (Get-FileHash -LiteralPath $NodeExe -Algorithm SHA256 -ErrorAction Stop).Hash
if ($actualNodeHash -ne $expectedNodeHash) {
  throw 'Pinned Node.js executable failed verification. Restore Node 24.24.0 from the official Windows x64 archive.'
}
