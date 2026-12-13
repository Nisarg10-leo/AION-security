#!/usr/bin/env bash
# Provision and optionally start loopback Ollama with the pinned AION model.
set -euo pipefail

MODE="bootstrap"
if [[ "${1:-}" == "--start" ]]; then
  MODE="start"
elif [[ "${1:-}" == "--bootstrap" || -z "${1:-}" ]]; then
  MODE="bootstrap"
else
  printf 'Usage: %s [--bootstrap|--start]\n' "$0" >&2
  exit 2
fi

APP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_DIR="$(cd -- "$APP_DIR/../.." && pwd)"
MODEL="${AION_OLLAMA_MODEL:-qwen3.5:2b-q4_K_M}"
STORE_DIR="${AION_OLLAMA_MODELS:-$ROOT_DIR/.models/ollama}"
HOST="${AION_OLLAMA_HOST:-127.0.0.1:11434}"
BASE_URL="http://${HOST}"
PID_FILE="$APP_DIR/.local-graph/ollama.owned.pid"
LOG_FILE="$APP_DIR/.local-graph/ollama.log"

PYTHON_BIN="$APP_DIR/.venv/bin/python"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3.12 || command -v python3)"
fi

find_ollama() {
  local candidate
  if candidate="$(command -v ollama 2>/dev/null)"; then
    printf '%s\n' "$candidate"
    return 0
  fi
  for candidate in \
    /opt/homebrew/bin/ollama \
    /usr/local/bin/ollama \
    /Applications/Ollama.app/Contents/Resources/ollama \
    "$HOME/.local/bin/ollama"
  do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

install_ollama() {
  case "$(uname -s)" in
    Darwin)
      if command -v brew >/dev/null 2>&1; then
        printf '[AION] Installing Ollama via Homebrew...\n'
        HOMEBREW_NO_AUTO_UPDATE=1 brew install ollama
      else
        printf 'Ollama not found. Install Homebrew or download Ollama from https://ollama.com/download\n' >&2
        return 1
      fi
      ;;
    Linux)
      if command -v curl >/dev/null 2>&1 && { [[ "$(id -u)" -eq 0 ]] || sudo -n true >/dev/null 2>&1 || [[ -t 0 ]]; }; then
        printf '[AION] Installing Ollama via official installer...\n'
        curl -fsSL https://ollama.com/install.sh | sh
      else
        printf 'Ollama not found. Install it from https://ollama.com/download (curl -fsSL https://ollama.com/install.sh | sh).\n' >&2
        return 1
      fi
      ;;
    *)
      printf 'Unsupported OS for automatic Ollama installation. Install from https://ollama.com/download.\n' >&2
      return 1
      ;;
  esac
}

api_status() {
  "$PYTHON_BIN" - "$BASE_URL/api/tags" "$MODEL" <<'PY'
import json
import sys
import urllib.error
import urllib.request

url, model = sys.argv[1], sys.argv[2]
want = model if ":" in model else f"{model}:latest"
try:
    with urllib.request.urlopen(url, timeout=1.5) as resp:
        rows = json.loads(resp.read(1_000_000)).get("models", [])
    names = {row.get("name") for row in rows if isinstance(row, dict)}
    if model in names or want in names:
        print("READY")
    else:
        print("MISSING_MODEL")
except (OSError, TimeoutError, urllib.error.URLError, json.JSONDecodeError):
    print("OFFLINE")
PY
}

stop_owned_daemon() {
  if [[ -f "$PID_FILE" ]]; then
    local opid
    opid="$(cat "$PID_FILE" 2>/dev/null || true)"
    rm -f "$PID_FILE"
    if [[ -n "$opid" ]] && kill -0 "$opid" 2>/dev/null; then
      kill "$opid" 2>/dev/null || true
    fi
  fi
}

OLLAMA_BIN=""
if ! OLLAMA_BIN="$(find_ollama)"; then
  install_ollama
  OLLAMA_BIN="$(find_ollama)"
fi

mkdir -p "$STORE_DIR" "$APP_DIR/.local-graph"

SPAWNED_TEMP=0
STATE="$(api_status)"
if [[ "$STATE" == "OFFLINE" ]]; then
  printf '[AION] Starting loopback Ollama (%s) using model store %s...\n' "$HOST" "$STORE_DIR"
  OLLAMA_MODELS="$STORE_DIR" OLLAMA_NO_CLOUD=1 OLLAMA_HOST="$HOST" \
    nohup "$OLLAMA_BIN" serve >"$LOG_FILE" 2>&1 &
  SPAWNED_PID=$!
  printf '%s\n' "$SPAWNED_PID" > "$PID_FILE"
  if [[ "$MODE" == "bootstrap" ]]; then
    SPAWNED_TEMP=1
    trap stop_owned_daemon EXIT
  fi

  for _ in $(seq 1 40); do
    if ! kill -0 "$SPAWNED_PID" 2>/dev/null; then
      printf 'Ollama server exited unexpectedly. Check %s\n' "$LOG_FILE" >&2
      exit 1
    fi
    STATE="$(api_status)"
    if [[ "$STATE" != "OFFLINE" ]]; then
      break
    fi
    sleep 0.5
  done

  if [[ "$STATE" == "OFFLINE" ]]; then
    printf 'Ollama server did not become ready on %s. Check %s\n' "$HOST" "$LOG_FILE" >&2
    exit 1
  fi
fi

if [[ "$STATE" == "MISSING_MODEL" ]]; then
  printf '[AION] Pulling local LLM model %s (first-time setup)...\n' "$MODEL"
  OLLAMA_HOST="$HOST" OLLAMA_MODELS="$STORE_DIR" "$OLLAMA_BIN" pull "$MODEL"
  STATE="$(api_status)"
fi

if [[ "$STATE" != "READY" ]]; then
  printf 'Local LLM model %s is not ready (state: %s).\n' "$MODEL" "$STATE" >&2
  exit 1
fi

printf '[AION] Local LLM ready: %s at %s\n' "$MODEL" "$BASE_URL"

if [[ "$MODE" == "bootstrap" && "$SPAWNED_TEMP" -eq 1 ]]; then
  stop_owned_daemon
  trap - EXIT
fi
