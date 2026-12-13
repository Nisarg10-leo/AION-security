#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
source environment.sh
if [[ -f .local-graph/env ]]; then source .local-graph/env; fi
exec .venv/bin/python -m uvicorn app.server:app --host 127.0.0.1 --port 8000 "$@"
