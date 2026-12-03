#!/usr/bin/env bash
# Run the offline guardrail demos INSIDE the hardened Docker sandbox (Layer 4).
# Usage: ./run-sandbox.sh [all|input|action|loop|hitl|output] [project-dir]
set -euo pipefail

IMAGE_NAME="coding-agent-sandbox"
DEMO_MODE="${1:-all}"
PROJECT_DIR="${2:-$(pwd)/sample_workspace}"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed or not on PATH. See README.md -> Prerequisites." >&2
  exit 1
fi
if [ ! -d "${PROJECT_DIR}" ]; then
  echo "Project directory not found: ${PROJECT_DIR}" >&2
  exit 1
fi
PROJECT_DIR="$(cd "${PROJECT_DIR}" && pwd)"  # docker -v needs an absolute path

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
