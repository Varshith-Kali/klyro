#!/usr/bin/env bash
# Native POSIX (Linux/macOS) launcher for the platform.
# Mirrors run-native.ps1 preflight, single-lockfile install, doctor gate, build, and startup.
set -euo pipefail

cd "$(dirname "$0")"

PORT="${PORT:-3000}"
export PORT
export PROMPTFOO_DISABLE_TELEMETRY=1

echo "=== Platform Native Preflight (POSIX) ==="

if ! command -v node >/dev/null 2>&1; then
  echo "ERROR: Node.js is not installed. Expected >=22.15.0 <25." >&2
  exit 1
fi

NODE_VERSION="$(node --version)"
echo "Node.js ${NODE_VERSION}"
if ! echo "${NODE_VERSION}" | grep -Eq '^v(22|23|24)\.'; then
  echo "ERROR: Unsupported Node.js version ${NODE_VERSION}. Expected >=22.15.0 <25." >&2
  exit 1
fi

# Enforce single lockfile discipline
node scripts/check-single-lockfile.mjs

if [ ! -d "node_modules" ]; then
  if [ -f "bun.lock" ] && command -v bun >/dev/null 2>&1; then
    echo "Installing dependencies from bun.lock..."
    bun install --frozen-lockfile
  elif [ -f "package-lock.json" ]; then
    echo "Installing dependencies from package-lock.json..."
    npm ci --no-audit --no-fund
  else
    echo "Installing dependencies via npm..."
    npm install --no-audit --no-fund
  fi
fi

npm run doctor -- --port="${PORT}"

echo "Building production frontend bundle..."
npm run build

echo "Starting the platform natively on http://127.0.0.1:${PORT} ..."
export NODE_ENV=production
exec npx tsx server.ts
