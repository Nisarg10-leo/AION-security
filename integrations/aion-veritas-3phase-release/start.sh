#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
source environment.sh
if [[ -f .local-graph/env ]]; then
  source .local-graph/env
  if ! .local-graph/neo4j-community-5.26.35/bin/neo4j status >/dev/null 2>&1; then
    .local-graph/neo4j-community-5.26.35/bin/neo4j start
  fi
fi
exec .venv/bin/python -m unified "$@"
