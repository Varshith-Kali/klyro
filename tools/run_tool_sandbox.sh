#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <image> <artifact-path> <scanner-command...>" >&2
  exit 2
fi

IMAGE="$1"
ARTIFACT_PATH="$2"
shift 2

if [[ ! -f "$ARTIFACT_PATH" ]]; then
  echo "ERROR: Artifact does not exist: $ARTIFACT_PATH" >&2
  exit 1
fi

RUNTIME=""
if command -v podman >/dev/null 2>&1; then
  RUNTIME="podman"
elif command -v docker >/dev/null 2>&1; then
  RUNTIME="docker"
else
  echo "TOOL UNAVAILABLE: Neither podman nor docker is available for rootless container sandboxing." >&2
  exit 127
fi

ABS_PATH="$(cd "$(dirname "$ARTIFACT_PATH")" && pwd)/$(basename "$ARTIFACT_PATH")"

exec "$RUNTIME" run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --cpus="1.0" \
  --memory="1g" \
  --pids-limit="64" \
  --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  -v "${ABS_PATH}:/scan/target:ro" \
  "$IMAGE" "$@"
