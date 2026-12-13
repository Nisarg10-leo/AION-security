#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
source environment.sh

FORCE_REFRESH=0
if [[ "${1:-}" == "--refresh" ]]; then
  FORCE_REFRESH=1
  shift
fi

test -x .venv/bin/python

java_usable() {
  .venv/bin/python - <<'PY' >/dev/null 2>&1
import re
import subprocess
out = subprocess.check_output(["java", "-version"], stderr=subprocess.STDOUT, text=True)
match = re.search(r'"(\d+)(?:\.(\d+))?', out)
if not match:
    raise SystemExit(1)
major = int(match.group(1))
if major == 1 and match.group(2):
    major = int(match.group(2))
raise SystemExit(0 if major >= 17 else 1)
PY
}

prepend_java_candidate() {
  local dir="$1"
  if [[ -x "$dir/bin/java" ]]; then
    export JAVA_HOME="$dir"
    export PATH="$dir/bin:$PATH"
  fi
}

ensure_java() {
  if java_usable; then
    return 0
  fi
  for candidate in \
    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk@21 \
    /usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /usr/local/opt/openjdk@21 \
    /opt/homebrew/opt/openjdk \
    /usr/local/opt/openjdk \
    /Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home
  do
    prepend_java_candidate "$candidate"
    if java_usable; then
      return 0
    fi
  done

  case "$(uname -s)" in
    Darwin)
      if command -v brew >/dev/null 2>&1; then
        printf '[AION] Installing OpenJDK 21 via Homebrew for local Neo4j...\n'
        HOMEBREW_NO_AUTO_UPDATE=1 brew install openjdk@21
        prepend_java_candidate "$(brew --prefix openjdk@21)"
        prepend_java_candidate "$(brew --prefix openjdk@21)/libexec/openjdk.jdk/Contents/Home"
      fi
      ;;
    Linux)
      if command -v apt-get >/dev/null 2>&1 && { [[ "$(id -u)" -eq 0 ]] || sudo -n true >/dev/null 2>&1; }; then
        printf '[AION] Installing OpenJDK 21 via apt-get for local Neo4j...\n'
        if [[ "$(id -u)" -eq 0 ]]; then
          apt-get update -qq && apt-get install -y openjdk-21-jre-headless
        else
          sudo apt-get update -qq && sudo apt-get install -y openjdk-21-jre-headless
        fi
      fi
      ;;
  esac

  if ! java_usable; then
    printf 'Java 17+ (recommended: Java 21) is required for local Neo4j.\n' >&2
    return 1
  fi
}

ensure_java
mkdir -p .local-graph

home="$PWD/.local-graph/neo4j-community-5.26.35"
archive="${1:-.local-graph/neo4j-community-5.26.35-unix.tar.gz}"
if [[ ! -d "$home" ]]; then
  if [[ ! -f "$archive" ]]; then
    if [[ $# -gt 0 ]]; then
      printf 'Local Neo4j archive is missing.\n' >&2
      exit 2
    fi
    printf '[AION] Downloading Neo4j Community 5.26.35...\n'
    curl --fail --show-error --silent --location --max-time 240 \
      https://dist.neo4j.org/neo4j-community-5.26.35-unix.tar.gz -o "$archive"
  fi
  expected_sha=974b2233bcfe9e7527dbe9aa2e4e5bb648f84156af55d8e986b946dcbb07822b
  actual_sha="$(shasum -a 256 "$archive" | awk '{print $1}')"
  if [[ "$actual_sha" != "$expected_sha" ]]; then
    printf 'Neo4j archive checksum mismatch.\n' >&2
    exit 2
  fi
  tar -xzf "$archive" -C .local-graph
  .venv/bin/python - "$home/conf/neo4j.conf" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
settings = {
    "server.bolt.listen_address": "127.0.0.1:17687",
    "server.http.enabled": "false",
    "server.https.enabled": "false",
    "server.memory.heap.initial_size": "384m",
    "server.memory.heap.max_size": "768m",
    "server.memory.pagecache.size": "256m",
    "dbms.usage_report.enabled": "false",
}
original = p.read_text().splitlines()
keep = [line for line in original if line.partition("=")[0] not in settings]
p.write_text("\n".join(keep + [""] + [f"{key}={value}" for key, value in settings.items()]) + "\n")
PY
fi

if [[ ! -f .local-graph/env ]]; then
  pw="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(18))')"
  (
    umask 077
    {
      printf 'export NEO4J_URI=bolt://127.0.0.1:17687\n'
      printf 'export NEO4J_USER=neo4j\n'
      printf 'export NEO4J_PASSWORD=%s\n' "$pw"
      if [[ -n "${JAVA_HOME:-}" ]]; then
        printf 'export JAVA_HOME=%q\n' "$JAVA_HOME"
        printf 'export PATH="$JAVA_HOME/bin:$PATH"\n'
      fi
    } > .local-graph/env
  )
  chmod 600 .local-graph/env
  source .local-graph/env
  "$home/bin/neo4j-admin" dbms set-initial-password "$NEO4J_PASSWORD"
else
  source .local-graph/env
fi

if ! .venv/bin/python -c 'import socket; s=socket.create_connection(("127.0.0.1", 17687), 0.5); s.close()' >/dev/null 2>&1; then
  "$home/bin/neo4j" start
fi

.venv/bin/python - <<'PY'
from time import sleep
from unified.graph import ERRORS, local_driver
for _ in range(45):
    try:
        with local_driver() as driver:
            driver.verify_connectivity()
        break
    except ERRORS:
        sleep(1)
else:
    raise SystemExit("Local Neo4j did not start.")
PY

stamp=".local-graph/.projections-loaded"
if [[ "$FORCE_REFRESH" -eq 1 || ! -f "$stamp" ]]; then
  printf '[AION] Loading SENTINEL and assessment Neo4j projections...\n'
  graph=contributions/p3
  for label in veritas-2 veritas-3 prevent-5; do
    .venv/bin/python "$graph/scripts/load_person3_projection.py" "$graph/integration/exports/$label" --import-dir "$home/import"
  done
  for cutoff in $(seq 3 13); do
    .venv/bin/python "$graph/scripts/load_nexus_projection.py" "$graph/integration/exports/nexus-$cutoff" --import-dir "$home/import"
  done
  .venv/bin/python -m unified --refresh-projection
  touch "$stamp"
fi

printf '[AION] Neo4j ready at %s\n' "$NEO4J_URI"
