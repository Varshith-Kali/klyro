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
  echo "ERROR: Node.js is not installed. Expected >=24.24.0 <25." >&2
  exit 1
fi

NODE_VERSION="$(node --version)"
echo "Node.js ${NODE_VERSION}"
if ! node scripts/require-node.mjs; then
  echo "ERROR: Unsupported Node.js version ${NODE_VERSION}. Expected >=24.24.0 <25." >&2
  exit 1
fi

# Enforce single lockfile discipline
node scripts/check-single-lockfile.mjs

if [ ! -d "node_modules" ]; then
  if ! command -v bun >/dev/null 2>&1; then
    echo "ERROR: Bun 1.4.5 is required to install the bun.lock dependencies. Run the native setup instructions first." >&2
    exit 1
  fi
  bun install --frozen-lockfile
fi

profile=full
if [[ $# == 1 && "$1" == "--model-security" ]]; then
  profile=model-security
elif [[ $# != 0 ]]; then
  echo "Usage: bash run-native.sh [--model-security]" >&2
  exit 2
fi
node --import tsx scripts/doctor-native.mjs --port="${PORT}" --profile="$profile"

echo "Building production frontend bundle..."
bun run build

echo "Starting the platform natively on http://127.0.0.1:${PORT} ..."
export NODE_ENV=production
exec node --import tsx server.ts
