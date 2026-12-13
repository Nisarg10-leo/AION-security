#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
source environment.sh
test -x .venv/bin/python
command -v java >/dev/null
mkdir -p .local-graph
archive="${1:-.local-graph/neo4j-community-5.26.35-unix.tar.gz}"
if [[ ! -f "$archive" ]]; then
  if [[ $# -gt 0 ]]; then
    printf 'Local Neo4j archive is missing.\n' >&2
    exit 2
  fi
  curl --fail --show-error --silent --location --max-time 180 \
    https://dist.neo4j.org/neo4j-community-5.26.35-unix.tar.gz -o "$archive"
fi
expected_sha=974b2233bcfe9e7527dbe9aa2e4e5bb648f84156af55d8e986b946dcbb07822b
actual_sha="$(shasum -a 256 "$archive" | awk '{print $1}')"
if [[ "$actual_sha" != "$expected_sha" ]]; then
  printf 'Neo4j archive checksum mismatch.\n' >&2
  exit 2
fi
home="$PWD/.local-graph/neo4j-community-5.26.35"
if [[ ! -d "$home" ]]; then
  tar -xzf "$archive" -C .local-graph
  python3.12 - "$home/conf/neo4j.conf" <<'PY'
import sys
from pathlib import Path
p=Path(sys.argv[1])
settings={
    "server.bolt.listen_address":"127.0.0.1:17687",
    "server.http.enabled":"false", "server.https.enabled":"false",
    "server.memory.heap.initial_size":"384m","server.memory.heap.max_size":"768m",
    "server.memory.pagecache.size":"256m","dbms.usage_report.enabled":"false",
}
original=p.read_text().splitlines()
keep=[line for line in original if line.partition("=")[0] not in settings]
p.write_text("\n".join(keep+[""]+[f"{key}={value}" for key,value in settings.items()])+"\n")
PY
fi
if [[ ! -f .local-graph/env ]]; then
  (umask 077; { printf 'export NEO4J_URI=bolt://127.0.0.1:17687\nexport NEO4J_USER=neo4j\nexport NEO4J_PASSWORD='; openssl rand -hex 18; } > .local-graph/env)
  chmod 600 .local-graph/env
  source .local-graph/env
  "$home/bin/neo4j-admin" dbms set-initial-password "$NEO4J_PASSWORD"
else
  source .local-graph/env
fi
if ! "$home/bin/neo4j" status >/dev/null 2>&1; then "$home/bin/neo4j" start; fi
.venv/bin/python - <<'PY'
from time import sleep
from unified.graph import ERRORS, local_driver
for i in range(45):
    try:
        with local_driver() as driver:
            driver.verify_connectivity()
        break
    except ERRORS:
        sleep(1)
else:
    raise SystemExit("Local Neo4j did not start.")
PY
graph=contributions/p3
for label in veritas-2 veritas-3 prevent-5; do
  .venv/bin/python "$graph/scripts/load_person3_projection.py" "$graph/integration/exports/$label" --import-dir "$home/import"
done
for cutoff in $(seq 3 13); do
  .venv/bin/python "$graph/scripts/load_nexus_projection.py" "$graph/integration/exports/nexus-$cutoff" --import-dir "$home/import"
done
.venv/bin/python -m unified --refresh-projection
