#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
python3.12 -m venv .venv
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
