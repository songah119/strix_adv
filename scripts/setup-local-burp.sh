#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LOCAL_DIR="$PROJECT_ROOT/.strix-local"
LOCAL_BIN="$LOCAL_DIR/bin"

STRIX_BURP_PORT="${STRIX_BURP_PORT:-8080}"
STRIX_CAIDO_HOST_PORT="${STRIX_CAIDO_HOST_PORT:-48080}"
STRIX_IMAGE="${STRIX_IMAGE:-strix-sandbox:burp}"
STRIX_PYTHON="${STRIX_PYTHON:-3.12}"
STRIX_LLM="${STRIX_LLM:-openai/gpt-5.4-mini}"
SKIP_DOCKER_BUILD=false
SKIP_UV_SYNC=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-docker-build)
      SKIP_DOCKER_BUILD=true
      ;;
    --skip-uv-sync)
      SKIP_UV_SYNC=true
      ;;
    -h|--help)
      cat <<EOF
Usage: ./scripts/setup-local-burp.sh [options]

Options:
  --skip-docker-build  Do not build the strix-sandbox:burp image.
  --skip-uv-sync       Do not create/update the local Python environment.

Environment:
  STRIX_BURP_PORT         Burp listener port. Default: 8080
  STRIX_CAIDO_HOST_PORT   Host port for Strix Caido. Default: 48080
  STRIX_IMAGE             Sandbox image name. Default: strix-sandbox:burp
  STRIX_PYTHON            Python version for local Strix. Default: 3.12
  STRIX_LLM               Model for Strix. Default: openai/gpt-5.4-mini
  LLM_API_KEY             LLM provider API key. Required for OpenAI API usage.
  OPENAI_API_KEY          Also accepted for OpenAI models.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
  shift
done

info() {
  printf "\033[0;36m%s\033[0m\n" "$1"
}

warn() {
  printf "\033[1;33m%s\033[0m\n" "$1"
}

fail() {
  printf "\033[0;31m%s\033[0m\n" "$1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Missing required command: $1"
}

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

info "Preparing local Strix Burp workflow in $PROJECT_ROOT"

need_cmd docker
need_cmd curl

if ! docker info >/dev/null 2>&1; then
  fail "Docker is not running. Start Docker Desktop and rerun this script."
fi

mkdir -p "$LOCAL_BIN"

UV_BIN="$(find_uv)"
if [ -z "$UV_BIN" ]; then
  info "uv not found. Installing uv into $LOCAL_BIN"
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$LOCAL_BIN" sh
  UV_BIN="$LOCAL_BIN/uv"
fi

if [ ! -x "$UV_BIN" ]; then
  fail "uv installation failed: $UV_BIN is not executable"
fi

if [ "$SKIP_UV_SYNC" = false ]; then
  info "Creating/updating local Python environment"
  "$UV_BIN" python install "$STRIX_PYTHON"
  if [ -f "$PROJECT_ROOT/.venv/pyvenv.cfg" ] \
    && ! grep -q "version_info = $STRIX_PYTHON" "$PROJECT_ROOT/.venv/pyvenv.cfg"; then
    warn "Existing .venv does not use Python $STRIX_PYTHON. Recreating it."
    rm -rf "$PROJECT_ROOT/.venv"
  fi
  "$UV_BIN" sync --python "$STRIX_PYTHON" --extra sandbox
fi

if [ "$SKIP_DOCKER_BUILD" = false ]; then
  info "Building Burp-routed sandbox image"
  "$PROJECT_ROOT/scripts/docker.sh" burp
fi

cat > "$LOCAL_DIR/burp.env" <<EOF
STRIX_IMAGE=$STRIX_IMAGE
STRIX_BURP_PORT=$STRIX_BURP_PORT
STRIX_CAIDO_HOST_PORT=$STRIX_CAIDO_HOST_PORT
STRIX_PROXY_TOOLS=http://host.docker.internal:$STRIX_BURP_PORT
STRIX_BROWSER_PROXY=http://host.docker.internal:$STRIX_BURP_PORT
STRIX_PYTHON=$STRIX_PYTHON
STRIX_LLM=$STRIX_LLM
EOF

if [ -n "${LLM_API_KEY:-}" ]; then
  printf "LLM_API_KEY=%s\n" "$LLM_API_KEY" >> "$LOCAL_DIR/burp.env"
elif [ -n "${OPENAI_API_KEY:-}" ]; then
  printf "OPENAI_API_KEY=%s\n" "$OPENAI_API_KEY" >> "$LOCAL_DIR/burp.env"
fi

if [ -n "$STRIX_CAIDO_HOST_PORT" ] && port_is_busy "$STRIX_CAIDO_HOST_PORT"; then
  warn "Warning: localhost:$STRIX_CAIDO_HOST_PORT is currently in use."
  warn "Stop the existing service/container before running a scan, or choose another STRIX_CAIDO_HOST_PORT."
fi

if ! port_is_busy "$STRIX_BURP_PORT"; then
  warn "Warning: Burp does not appear to be listening on localhost:$STRIX_BURP_PORT yet."
  warn "Start Burp Proxy listener on all interfaces before running scripts/strix-burp.sh."
fi

cat <<EOF

Setup complete.

Use this checkout's Strix, not a globally installed binary:
  ./scripts/strix-burp.sh --target https://target.example.com

Burp listener:
  host: 0.0.0.0 or All interfaces
  port: $STRIX_BURP_PORT
  intercept: off

Burp upstream proxy to keep Caido populated:
  proxy host: 127.0.0.1
  proxy port: $STRIX_CAIDO_HOST_PORT

Local environment file:
  $LOCAL_DIR/burp.env

LLM:
  model: $STRIX_LLM
  key: set LLM_API_KEY or OPENAI_API_KEY in your shell, or add it to $LOCAL_DIR/burp.env
EOF
