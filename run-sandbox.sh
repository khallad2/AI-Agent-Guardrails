#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="coding-agent-sandbox"
DEMO_MODE="${1:-all}"
PROJECT_DIR="${2:-$(pwd)/sample_workspace}"

echo "[1/2] Building hardened sandbox image (${IMAGE_NAME})..."
docker build -t "${IMAGE_NAME}" .

echo "[2/2] Running Coding Agent inside isolated Docker Sandbox (Blast Radius = Zero)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v "${PROJECT_DIR}:/workspace:rw" \
  "${IMAGE_NAME}" \
  --demo "${DEMO_MODE}" \
  --workspace /workspace
