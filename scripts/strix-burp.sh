#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LOCAL_DIR="$PROJECT_ROOT/.strix-local"
LOCAL_BIN="$LOCAL_DIR/bin"
ENV_FILE="$LOCAL_DIR/burp.env"

if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

STRIX_BURP_PORT="${STRIX_BURP_PORT:-8080}"
STRIX_CAIDO_HOST_PORT="${STRIX_CAIDO_HOST_PORT:-48080}"
STRIX_IMAGE="${STRIX_IMAGE:-strix-sandbox:burp}"
STRIX_PROXY_TOOLS="${STRIX_PROXY_TOOLS:-http://host.docker.internal:$STRIX_BURP_PORT}"
STRIX_BROWSER_PROXY="${STRIX_BROWSER_PROXY:-http://host.docker.internal:$STRIX_BURP_PORT}"
STRIX_PYTHON="${STRIX_PYTHON:-3.12}"
STRIX_LLM="${STRIX_LLM:-openai/gpt-5.4-mini}"

export STRIX_IMAGE
export STRIX_BURP_PORT
export STRIX_CAIDO_HOST_PORT
export STRIX_PROXY_TOOLS
export STRIX_BROWSER_PROXY
export STRIX_PYTHON
export STRIX_LLM

if [[ "$STRIX_LLM" == openai/* ]] && [ -z "${LLM_API_KEY:-}" ] && [ -z "${OPENAI_API_KEY:-}" ]; then
  echo "OpenAI API key is missing for STRIX_LLM=$STRIX_LLM." >&2
  echo "Set one of these before running Strix:" >&2
  echo "  export LLM_API_KEY='sk-...'" >&2
  echo "  export OPENAI_API_KEY='sk-...'" >&2
  echo "" >&2
  echo "ChatGPT Pro subscription is separate from OpenAI API billing." >&2
  exit 1
fi

find_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
    return
  fi
  if [ -x "$LOCAL_BIN/uv" ]; then
    printf "%s\n" "$LOCAL_BIN/uv"
    return
  fi
  printf "\n"
}

port_is_busy() {
  local port="$1"
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "$port" >/dev/null 2>&1
    return $?
  fi

  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi

  return 1
}

UV_BIN="$(find_uv)"
if [ -z "$UV_BIN" ]; then
  echo "uv is not installed. Run ./scripts/setup-local-burp.sh first." >&2
  exit 1
fi

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      exec "$UV_BIN" run --project "$PROJECT_ROOT" --python "$STRIX_PYTHON" --extra sandbox strix "$@"
      ;;
  esac
done

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker Desktop first." >&2
  exit 1
fi

if ! docker image inspect "$STRIX_IMAGE" >/dev/null 2>&1; then
  echo "Sandbox image '$STRIX_IMAGE' is missing. Run ./scripts/setup-local-burp.sh first." >&2
  exit 1
fi

if ! port_is_busy "$STRIX_BURP_PORT" && [ "${STRIX_SKIP_BURP_CHECK:-}" != "1" ]; then
  echo "Burp is not listening on localhost:$STRIX_BURP_PORT." >&2
  echo "Start Burp Proxy listener on all interfaces, or set STRIX_SKIP_BURP_CHECK=1." >&2
  exit 1
fi

if [ -n "$STRIX_CAIDO_HOST_PORT" ] && port_is_busy "$STRIX_CAIDO_HOST_PORT"; then
  if [ "${STRIX_ALLOW_BUSY_CAIDO_PORT:-}" != "1" ]; then
    echo "localhost:$STRIX_CAIDO_HOST_PORT is already in use." >&2
    echo "This port is reserved for the Strix sandbox Caido instance." >&2
    echo "Stop the existing service/container, choose another STRIX_CAIDO_HOST_PORT," >&2
    echo "or set STRIX_CAIDO_HOST_PORT= to use a random port." >&2
    exit 1
  fi
fi

exec "$UV_BIN" run --project "$PROJECT_ROOT" --python "$STRIX_PYTHON" --extra sandbox strix "$@"
