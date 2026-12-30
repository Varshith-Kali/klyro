#!/usr/bin/env bash
set -euo pipefail

# Tool Supply-Chain Bootstrapper
# Installs exact versions from reviewed lockfiles and verifies upstream provenance.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
node "$ROOT_DIR/scripts/require-node.mjs"
VENV_ROOT="${WARDEN_VENV_ROOT:-$ROOT_DIR/.venvs}"
LOCK_DIR="$ROOT_DIR/tools/locks"
SRC_DIR="$VENV_ROOT/src"
mkdir -p "$VENV_ROOT" "$LOCK_DIR" "$SRC_DIR"

export PROMPTFOO_DISABLE_TELEMETRY=1
export PIP_DISABLE_PIP_VERSION_CHECK=1

log() { printf "[warden-tools] %s\n" "$*"; }
die() { printf "[warden-tools] ERROR: %s\n" "$*" >&2; exit 1; }

version_gte() {
  local actual="$1"
  local floor="$2"
  [[ -n "$actual" ]] && [[ "$(printf '%s\n%s\n' "$floor" "$actual" | sort -V | head -n 1)" == "$floor" ]]
}

extract_semver() {
  printf '%s' "$1" | grep -Eo '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true
}

require_python() {
  command -v "${PYTHON_BIN:-python3.11}" >/dev/null 2>&1 || die "Python 3.11 is required to provision isolated scanner virtual environments."
  command -v uv >/dev/null 2>&1 || die "Provision reviewed uv 0.13.15 before installing tools."
  [[ "$(uv --version)" == "uv 0.13.15"* ]] || die "Expected reviewed uv 0.13.15; do not silently substitute an unreviewed installer."
}

provision_venv() {
  local name="$1"
  local lockfile="$LOCK_DIR/${name}.lock.txt"
  shift
  local dir="$VENV_ROOT/$name"
  local python_bin="${PYTHON_BIN:-python3.11}"
  if [[ "$name" == "venv-redteam" ]]; then
    python_bin="${GARAK_PYTHON_BIN:-python3.12}"
    command -v "$python_bin" >/dev/null 2>&1 || die "Python 3.12 is required by the locked Garak dependency set."
  fi
  log "Provisioning isolated environment: $name"
  if [[ ! -x "$dir/bin/python" ]]; then
    uv venv --python "$python_bin" "$dir"
  fi
  if [[ -f "$lockfile" && -s "$lockfile" ]] && grep -q -- '--hash=sha256:' "$lockfile"; then
    log "Installing $name with strict --require-hashes from $lockfile"
    if [[ "$name" == "venv-scan" || "$name" == "venv-redteam" ]]; then
      command -v uv >/dev/null 2>&1 || die "Pinned uv is required for the official CPU Torch index"
      uv pip install --python "$dir/bin/python" --no-deps --require-hashes --torch-backend cpu -r "$lockfile"
    else
      uv pip install --python "$dir/bin/python" --no-deps --require-hashes -r "$lockfile"
    fi
  else
    die "Missing reviewed hash lock: $lockfile; refusing an unpinned fallback."
  fi
}

require_python

# 1. venv-scan: modelscan (protectai/modelscan) + fickling (Trail of Bits, >= 0.1.13) + modelaudit (promptfoo/modelaudit)
provision_venv "venv-scan" "modelscan" "fickling>=0.1.13" "modelaudit"
provision_venv "picklescan" "picklescan==1.0.5"

# 2. venv-aibom: OWASP AIBOM Generator from the canonical repository and exact commit.
AIBOM_REPO="https://github.com/GenAI-Security-Project/aibom-generator.git"
AIBOM_DIR="$SRC_DIR/owasp-aibom-generator"
log "Provisioning venv-aibom from $AIBOM_REPO"
if [[ ! -d "$AIBOM_DIR/.git" ]]; then
  git clone --depth 1 "$AIBOM_REPO" "$AIBOM_DIR" || die "Failed to clone OWASP AIBOM Generator from $AIBOM_REPO"
fi
[[ "$(git -C "$AIBOM_DIR" remote get-url origin)" == "$AIBOM_REPO" ]] || die "OWASP AIBOM origin is not canonical"
[[ -s "$LOCK_DIR/owasp-aibom.commit" ]] || die "Missing reviewed OWASP AIBOM commit lock"
PINNED_SHA="$(tr -d '[:space:]' < "$LOCK_DIR/owasp-aibom.commit")"
[[ "$PINNED_SHA" =~ ^[0-9a-f]{40}$ ]] || die "Invalid OWASP AIBOM commit lock"
git -C "$AIBOM_DIR" fetch --depth 1 origin "$PINNED_SHA" || die "Failed to fetch locked OWASP AIBOM commit"
git -C "$AIBOM_DIR" checkout --detach "$PINNED_SHA" || die "Failed to checkout locked OWASP AIBOM commit"
ACTUAL_AIBOM_SHA="$(git -C "$AIBOM_DIR" rev-parse HEAD)"
[[ "$ACTUAL_AIBOM_SHA" == "$PINNED_SHA" ]] || die "OWASP AIBOM checkout does not match the lock"
python3 "$ROOT_DIR/tools/aibom-dependency-overlay.py" "$AIBOM_DIR" || die "Reviewed OWASP AIBOM packaging overlay failed"
[[ -s "$LOCK_DIR/aibom-generator.uv.lock" ]] || die "Missing OWASP AIBOM dependency lock"
command -v uv >/dev/null 2>&1 || die "uv is required to apply the hashed OWASP AIBOM lock"
cp "$LOCK_DIR/aibom-generator.uv.lock" "$AIBOM_DIR/uv.lock"
UV_PROJECT_ENVIRONMENT="$VENV_ROOT/venv-aibom" uv sync --project "$AIBOM_DIR" --locked --python "$(command -v "${PYTHON_BIN:-python3.11}")" || die "Locked OWASP AIBOM dependency install failed"
log "Pinned OWASP AIBOM Generator commit SHA: $ACTUAL_AIBOM_SHA"

# 3. Node isolated tools: @cdxgen/cdxgen (>= 13.7.0, NOT @cyclonedx/cdxgen) and promptfoo with --ignore-scripts
if ! command -v npm >/dev/null 2>&1; then
  die "npm is required to install @cdxgen/cdxgen and promptfoo."
fi
NPM_DIR="$VENV_ROOT/npm-tools"
mkdir -p "$NPM_DIR"
cp "$ROOT_DIR/tools/npm-tools.package.json" "$NPM_DIR/package.json"
[[ -s "$LOCK_DIR/npm-tools.package-lock.json" ]] || die "Missing npm integrity lockfile"
cp "$LOCK_DIR/npm-tools.package-lock.json" "$NPM_DIR/package-lock.json"
log "Installing exact @cdxgen/cdxgen and promptfoo versions from npm lockfile..."
npm --prefix "$NPM_DIR" ci --ignore-scripts --no-audit --no-fund

# 4. venv-redteam: isolated Garak environment and official CPU Torch wheel.
provision_venv "venv-redteam" "garak>=0.17.0"
uv pip check --python "$VENV_ROOT/venv-redteam/bin/python" || die "Garak's locked environment has incompatible or missing dependencies."

# 5. Optional Microsoft PyRIT archive status check
PYRIT_STATUS="not_checked"
if command -v curl >/dev/null 2>&1; then
  PYRIT_ARCHIVED="$(curl -fsSL --max-time 5 https://api.github.com/repos/Azure/PyRIT 2>/dev/null | grep -Eo '"archived"[[:space:]]*:[[:space:]]*(true|false)' | head -n 1 || true)"
  if [[ "$PYRIT_ARCHIVED" == *true* ]]; then
    PYRIT_STATUS="SKIPPED: Azure/PyRIT is archived on GitHub"
  elif [[ "$PYRIT_ARCHIVED" == *false* ]]; then
    PYRIT_STATUS="OPTIONAL (active upstream; install manually into venv-redteam if desired)"
  else
    PYRIT_STATUS="SKIPPED: Unable to verify Azure/PyRIT archive status offline"
  fi
fi
log "Microsoft PyRIT status: $PYRIT_STATUS"

# 6. Strict version floor verification
verify_floor() {
  local label="$1"
  local bin="$2"
  local floor="$3"
  [[ -x "$bin" ]] || die "$label binary missing at $bin"
  local raw ver
  raw="$("$bin" --version 2>&1 | head -n 1 | tr -d '\r' || true)"
  ver="$(extract_semver "$raw")"
  if [[ -n "$floor" ]]; then
    version_gte "$ver" "$floor" || die "$label version '$ver' is below required floor '$floor' (raw: $raw)"
  fi
  printf "%-18s | %-12s | %-12s | %s\n" "$label" "VERIFIED" "${ver:-installed}" "$raw"
}

echo ""
printf "%-18s | %-12s | %-12s | %s\n" "TOOL" "STATUS" "VERSION" "PROVENANCE / OUTPUT"
printf "%-18s-+-%-12s-+-%-12s-+-%s\n" "------------------" "------------" "------------" "----------------------------------------"
verify_floor "modelscan"   "$VENV_ROOT/venv-scan/bin/modelscan"                 ""
verify_floor "fickling"    "$VENV_ROOT/venv-scan/bin/fickling"                  "0.1.13"
verify_floor "modelaudit"  "$VENV_ROOT/venv-scan/bin/modelaudit"                ""
verify_floor "garak"       "$VENV_ROOT/venv-redteam/bin/garak"                  "0.17.0"
verify_floor "cdxgen"      "$VENV_ROOT/npm-tools/node_modules/.bin/cdxgen"      "13.7.0"
verify_floor "promptfoo"   "$VENV_ROOT/npm-tools/node_modules/.bin/promptfoo"   ""
printf "%-18s | %-12s | %-12s | %s\n" "owasp-aibom" "VERIFIED" "${ACTUAL_AIBOM_SHA:0:12}" "$AIBOM_REPO"
printf "%-18s | %-12s | %-12s | %s\n" "pyrit" "SKIPPED" "n/a" "$PYRIT_STATUS"
