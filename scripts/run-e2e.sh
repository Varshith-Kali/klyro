#!/usr/bin/env bash
set -euo pipefail

# WARDEN Phase 3 End-to-End Proving Script
# Runs real verification against benign Hugging Face metadata (recording exact revision SHAs),
# locally generated positive & negative controls (never downloaded, never executed),
# failure drills, and optional local Ollama red-team preflight, writing evidence/E2E_REPORT.md.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT="${WARDEN_E2E_REPORT:-$ROOT_DIR/evidence/E2E_REPORT.md}"
mkdir -p "$(dirname "$REPORT")"

NOW_ISO="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

{
  echo "# WARDEN End-to-End Proving Report"
  echo ""
  echo "- Generated at: \`$NOW_ISO\`"
  echo "- Host: \`$(uname -srm)\`"
  echo ""
} > "$REPORT"

echo "1. Running doctor snapshot..."
bash "$ROOT_DIR/scripts/doctor.sh" --advisory --out="$ROOT_DIR/evidence/doctor.json" || true
{
  echo "## 1. Environment & Tool Doctor"
  echo ""
  echo '```json'
  cat "$ROOT_DIR/evidence/doctor.json"
  echo '```'
  echo ""
} >> "$REPORT"

echo "2. Verifying real benign Hugging Face model revisions (metadata only, zero weight execution)..."
{
  echo "## 2. Real Benign Model Revision Checks"
  echo ""
  echo "| Model Repo | HTTP Status | Resolved Commit SHA |"
  echo "| --- | --- | --- |"
} >> "$REPORT"

for repo in "google-bert/bert-base-uncased" "sshleifer/tiny-gpt2" "hf-internal-testing/tiny-random-gpt2"; do
  resp="$(curl -fsSL --max-time 8 "https://huggingface.co/api/models/$repo" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    sha="$(printf '%s' "$resp" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.sha || 'unknown');" 2>/dev/null || echo "parse_error")"
    echo "| \`$repo\` | 200 OK | \`$sha\` |" >> "$REPORT"
  else
    echo "| \`$repo\` | NETWORK_UNAVAILABLE | not_measured (offline or blocked) |" >> "$REPORT"
  fi
done
echo "" >> "$REPORT"

echo "3. Running Rust pipeline E2E (if cargo is installed)..."
{
  echo "## 3. Rust Pipeline Stages A–G & Controls"
  echo ""
} >> "$REPORT"
if command -v cargo >/dev/null 2>&1; then
  RUST_E2E_OUT="$ROOT_DIR/evidence/rust_e2e.md"
  if cargo run -p warden-cli -- e2e --out "$RUST_E2E_OUT"; then
    cat "$RUST_E2E_OUT" >> "$REPORT"
  else
    echo "Rust E2E exited non-zero." >> "$REPORT"
    exit 1
  fi
else
  echo "SKIPPED: \`cargo\` not installed in this environment (UNVERIFIED). Run on a host with Rust toolchain." >> "$REPORT"
fi
echo "" >> "$REPORT"

echo "4. Running TypeScript/Vitest positive controls, negative controls, self-audit, and failure drills..."
{
  echo "## 4. Self-Audit, Ground-Truth Vulnerable Chat App & Failure Drills (Vitest)"
  echo ""
  echo '```text'
} >> "$REPORT"
if bun run test >> "$REPORT" 2>&1; then
  echo '```' >> "$REPORT"
else
  echo '```' >> "$REPORT"
  echo "Vitest suite failed — see $REPORT" >&2
  exit 1
fi
echo "" >> "$REPORT"

echo "5. Checking local Ollama (127.0.0.1:11434) availability for local LLM red-team target..."
{
  echo "## 5. Local Ollama Red-Team Target Check"
  echo ""
} >> "$REPORT"
if curl -fsS --max-time 3 "http://127.0.0.1:11434/api/tags" > "$ROOT_DIR/evidence/ollama_tags.json" 2>/dev/null; then
  echo "Local Ollama reachable on \`127.0.0.1:11434\`. Available models:" >> "$REPORT"
  echo '```json' >> "$REPORT"
  cat "$ROOT_DIR/evidence/ollama_tags.json" >> "$REPORT"
  echo '```' >> "$REPORT"
else
  echo "TOOL_UNAVAILABLE: Local Ollama not reachable on \`127.0.0.1:11434\`. Start via \`docker compose --profile redteam up -d && docker compose exec ollama ollama pull tinyllama\`." >> "$REPORT"
fi

echo "E2E report written to $REPORT"
