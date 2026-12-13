#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
source environment.sh

# 1. Auto-install Python 3.12 virtual environment and pinned packages on first run.
if [[ ! -x .venv/bin/python ]] || ! .venv/bin/python -c "import requests, neo4j, defusedxml, jsonschema, orjson, ijson, semver, zstandard" >/dev/null 2>&1; then
  ./bootstrap.sh --python-only
fi

# 2. Ensure Neo4j 5.26.35 + projections are provisioned and running.
if [[ "${AION_SKIP_GRAPH:-0}" != "1" ]]; then
  if [[ ! -f .local-graph/env || ! -d .local-graph/neo4j-community-5.26.35 || ! -f .local-graph/.projections-loaded ]]; then
    if ! ./scripts/provision-graph.sh; then
      printf '[WARN] Neo4j unavailable; running with ontology-validated in-memory graph.\n' >&2
    fi
  fi
  if [[ -f .local-graph/env ]]; then
    source .local-graph/env
    if [[ -x .local-graph/neo4j-community-5.26.35/bin/neo4j ]]; then
      if ! .venv/bin/python -c 'import socket; s=socket.create_connection(("127.0.0.1", 17687), 0.5); s.close()' >/dev/null 2>&1; then
        printf '[AION] Starting local Neo4j on 127.0.0.1:17687...\n'
        .local-graph/neo4j-community-5.26.35/bin/neo4j start || \
          printf '[WARN] Neo4j failed to start; continuing with in-memory graph fallback.\n' >&2
      fi
    fi
  fi
fi

server_pid=""
cleanup() {
  local rc=$?
  if [[ -n "$server_pid" ]] && kill -0 "$server_pid" 2>/dev/null; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  local pid_file=".local-graph/ollama.owned.pid"
  if [[ -f "$pid_file" ]]; then
    local opid
    opid="$(cat "$pid_file" 2>/dev/null || true)"
    rm -f "$pid_file"
    if [[ -n "$opid" ]] && kill -0 "$opid" 2>/dev/null; then
      kill "$opid" 2>/dev/null || true
    fi
  fi
  return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 3. Ensure loopback Ollama + qwen3.5:2b-q4_K_M model are provisioned and serving.
if [[ "${AION_SKIP_LLM:-0}" != "1" ]]; then
  if ! ./scripts/provision-llm.sh --start; then
    printf '[WARN] Ollama local LLM unavailable; continuing with deterministic OSV remediation guidance.\n' >&2
  fi
fi

# 4. Launch the AION Command Center server.
printf '[AION] Loading AION Core runtime and starting Command Center server...\n'
.venv/bin/python -m unified "$@" &
server_pid=$!
wait "$server_pid"
