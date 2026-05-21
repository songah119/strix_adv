#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="strix-sandbox"
TAG="${1:-dev}"
BUILD_ARGS=()

if [ "$TAG" = "burp" ]; then
  BUILD_ARGS+=(
    --build-arg STRIX_PROXY_TOOLS_DEFAULT=http://host.docker.internal:8080
    --build-arg STRIX_BROWSER_PROXY_DEFAULT=http://host.docker.internal:8080
  )
fi

echo "Building $IMAGE:$TAG ..."
docker build \
  "${BUILD_ARGS[@]}" \
  -f "$PROJECT_ROOT/containers/Dockerfile" \
  -t "$IMAGE:$TAG" \
  "$PROJECT_ROOT"

echo "Done: $IMAGE:$TAG"
