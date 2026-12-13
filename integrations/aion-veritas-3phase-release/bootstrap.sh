#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

PYTHON_ONLY=0
if [[ "${1:-}" == "--python-only" ]]; then
  PYTHON_ONLY=1
fi

find_python312() {
  local candidate
  for candidate in \
    "$(command -v python3.12 2>/dev/null || true)" \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12 \
    /opt/homebrew/opt/python@3.12/bin/python3.12 \
    /usr/local/opt/python@3.12/bin/python3.12 \
    "$(command -v python3 2>/dev/null || true)"
  do
    if [[ -n "$candidate" && -x "$candidate" ]] && \
       "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)' >/dev/null 2>&1
    then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

PYTHON_BIN=""
if ! PYTHON_BIN="$(find_python312)"; then
  case "$(uname -s)" in
    Darwin)
      if command -v brew >/dev/null 2>&1; then
        printf '[AION] Installing Python 3.12 via Homebrew...\n'
        HOMEBREW_NO_AUTO_UPDATE=1 brew install python@3.12
        PYTHON_BIN="$(find_python312 || true)"
      fi
      ;;
  esac
fi

if [[ -z "$PYTHON_BIN" ]]; then
  printf 'Python 3.12 is required. Install python3.12 (e.g. brew install python@3.12 or apt-get install python3.12 python3.12-venv) and re-run.\n' >&2
  exit 1
fi

if [[ ! -x .venv/bin/python ]]; then
  printf '[AION] Creating Python 3.12 virtual environment...\n'
  "$PYTHON_BIN" -m venv .venv
fi

if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" && -d offline-wheels ]]; then
  .venv/bin/python -m pip --disable-pip-version-check install --no-index \
    --find-links offline-wheels --require-hashes -r requirements-core.txt -r requirements-integration.txt -r requirements-three-phase.txt
else
  # Strip platform-specific wheel hashes when offline-wheels is absent or running on macOS/arm64.
  requirements_dir="$(mktemp -d)"
  trap 'rm -rf -- "$requirements_dir"' EXIT
  for requirements_file in requirements-core.txt requirements-integration.txt requirements-three-phase.txt; do
    sed -E 's/[[:space:]]+--hash=sha256:[0-9a-f]+//g' "$requirements_file" >"$requirements_dir/$requirements_file"
  done
  .venv/bin/python -m pip --disable-pip-version-check install \
    -r "$requirements_dir/requirements-core.txt" \
    -r "$requirements_dir/requirements-integration.txt" \
    -r "$requirements_dir/requirements-three-phase.txt"
fi
.venv/bin/python -m pip check

if [[ "$PYTHON_ONLY" -eq 1 || "${AION_SKIP_PROVISION:-0}" == "1" ]]; then
  exit 0
fi

if ! ./scripts/provision-graph.sh; then
  printf '[WARN] Neo4j setup did not complete automatically (in-memory graph fallback remains active).\n' >&2
fi

if ! ./scripts/provision-llm.sh --bootstrap; then
  printf '[WARN] Local Ollama setup did not complete automatically (deterministic OSV fallback remains active).\n' >&2
fi
