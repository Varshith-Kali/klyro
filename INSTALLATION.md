# Windows Installation and First Run

This guide installs the platform natively on Windows. It keeps Node, Bun, Python scanner tools, and generated data inside the repository or in isolated tool environments where possible. It does not use WSL.

## Requirements

- Windows 10/11, PowerShell, Git, internet access, and Python 3.11 for the scanner environment (the setup uses pinned uv to locate it).
- Allow several gigabytes of free disk space for the pinned runtimes and isolated scanner environments. The scripts do not download model weights.
- Use a trusted, small model artifact for scan testing. The scanning pipeline is static; do not load or execute an artifact to test the scanner.

## Install

Open PowerShell and run:

```powershell
git clone https://github.com/Varshith-Kali/klyro.git
Set-Location .\klyro

# Installs repository-local Node 24.24.0, Bun 1.4.5, and hash-locked uv.
pwsh -NoProfile -File .\scripts\setup-windows.ps1

# Installs pinned scanners and generators into isolated .venvs environments.
pwsh -NoProfile -File .\tools\bootstrap_tools.ps1

# The launcher installs the root dependencies from bun.lock if needed,
# checks the native tools, builds the UI, then starts the API and web console.
.\run-native.ps1
```

The launcher must finish its doctor gate with all eight engines available. If it reports a missing tool, use the exact fix shown by the doctor and rerun it. Do not use `-CleanRebuild` with `tools/bootstrap_tools.ps1` unless you intend to delete and recreate the isolated `.venvs` directory.

To stop the server, press **Ctrl+C** in the PowerShell window.

## Open the UI and verify the setup

1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).
2. On first launch, claim the administrator account in the sign-in dialog. Choose your own username and a unique strong password; this account is stored in the local database.
3. Open **Diagnostics** and confirm the doctor status and engine versions.
4. In **Scan**, choose a local file, a model hub URL, or an inert built-in fixture. Run one scan and open its result. Hub inspection can be partial (`HEADER_ONLY`); check the coverage label and hash status before interpreting the verdict.
5. Open **AISBOM Explorer** to inspect the scan BOM, generate a project BOM for a directory under the configured scan base, compare BOMs, or export CycloneDX and signed evidence.
6. Open **Findings Graph** to inspect persisted findings, relationships, and coverage gaps. Use **Policies** and **Triage** to review policy outcomes and finding lifecycle actions.
7. For red teaming, use a target you own on loopback. Create a signed scope, run preflight, inspect and approve the plan, then run the attack phase. The attack phase is intentionally blocked until explicit in-app approval. Do not point it at public or third-party systems.

## Configure storage and host paths (optional)

The default database is local SQLite. To keep application data outside the checkout, set these variables before starting `run-native.ps1`:

```powershell
$env:KLYRO_DB_PATH = 'C:\KlyroData\platform.sqlite'
$env:KLYRO_SCAN_BASE_DIR = 'C:\KlyroData\scans'
New-Item -ItemType Directory -Force $env:KLYRO_SCAN_BASE_DIR | Out-Null
.\run-native.ps1
```

The server only accepts project-scan paths beneath `KLYRO_SCAN_BASE_DIR`. Keep API keys, OIDC credentials, and other secrets in your process environment or a local secret manager; never commit them to `.env` files.

For production OIDC, set `KLYRO_OIDC_ISSUER`, `KLYRO_OIDC_AUDIENCE`, and an HTTPS `KLYRO_OIDC_JWKS_URL`. The platform pins RS256, checks the issuer, audience, expiry, not-before time, and subject, and rejects key URLs supplied by a token. The HS256 compatibility path requires both `NODE_ENV=development` and `KLYRO_OIDC_ALLOW_HS256_DEV=1`; it is disabled in production.

PostgreSQL is optional for normal UI use. To run the PostgreSQL-specific tests, start a local PostgreSQL server and set `TEST_POSTGRES_URL` in the test process. The test suite skips those cases when the variable is absent.

## Verify or troubleshoot

```powershell
pwsh -NoProfile -File .\scripts\verify-host.ps1 -SkipPlaywright -SkipLighthouse
```

The verifier saves logs under the ignored local `evidence/host-runs/` directory. Build, doctor, docs, security, and quality checks are available individually with `bun run <script-name>`; see [README.md](README.md).

The current local assessment is **NO-GO** while feature coverage and several accuracy, red-team, SBOM, graph, and UI benchmarks remain incomplete. Read [STATUS.md](STATUS.md) before treating a green individual test as release approval.

The shared scanner environment requires Python 3.11. If doctor reports an older environment on another Python version, run `pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment`. The previous scanner environment is preserved as a timestamped backup. Network/package installation failures stop setup and must be resolved before claiming supported tool operation.
