# Runbook

## Launch from the competition archive

Extract the archive and run these commands from its root on WSL/Linux x86-64 with CPython 3.12.

```bash
sha256sum -c SHA256SUMS
./bootstrap.sh
./start.sh
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/). Startup assembles the in-memory demo from frozen release inputs and prints the URL when ready. Allow startup to complete before opening the browser. Both pip installs use the bundled SHA-256-locked wheels. The browser replay recording opens by double-clicking `web/offline.html`, including when the local server is unavailable.

## Provision or explicitly refresh the local graph

With Java 21 available, run the following once before launching or relaunching the application.

```bash
./scripts/provision-graph.sh
./start.sh
```

The script obtains the official pinned 5.26.35 Community archive and verifies its SHA-256 before extracting it. To use a predownloaded archive with no network dependency, pass its path.

```bash
./scripts/provision-graph.sh /path/to/neo4j-community-5.26.35-unix.tar.gz
```

The graph writes target the dedicated local fixture database on Bolt `127.0.0.1:17687`. The script keeps credentials in `.local-graph/env` with restricted permissions. The app uses fixed bounded queries, and keeps working when the graph cannot be reached. Its two graph panels label SENTINEL and D004-B scopes separately. Community 5.26 supports Java 21. [Neo4j system requirements](https://neo4j.com/docs/operations-manual/current/installation/requirements/)

## Reset

Click **Reset demo**. This returns the UI to the accepted cutoff 4 and rereads the corresponding Core result. Each view uses an explicit accepted sequence and world-valid time. **Replay next accepted event** changes the view cursor and returns an existing fixture transaction. To reset the recorded page, use its **Reset presentation** button. For an entirely fresh process, stop the foreground server with Ctrl+C and run `./start.sh` again.

## Local interfaces and verification

`GET /api/catalogue` gives the live scenario catalogue and accepted IDs. `POST /api/run` consumes a bounded JSON object such as:

```bash
curl -sS -H 'Content-Type: application/json' \
  -d '{"action":"gate","cutoff":4,"key":"synthetic:veritas:nexus-simulate-removing-shared-review"}' \
  http://127.0.0.1:8765/api/run
```

The response wraps the original `sentinel.1` request and response. Read `response.gate.status` for the verdict and `response.error` for Core service errors. The analyst route requires its own D004-A scenario and cutoff. `fixtures/sentinel/interface.json` is the original frozen wire inventory. Its archived `demo/` paths correspond to `fixtures/sentinel/` here. The raw CLI is available independently of the browser.

```bash
source environment.sh
.venv/bin/python -m unified --validate-p2
.venv/bin/python -m pytest -q tests/test_integration.py
.venv/bin/python tests/acceptance_http.py verification/repeated
(cd aion && ../.venv/bin/python -m pytest -q)
(cd aion && ../.venv/bin/python -m aion.domains.sentinel demo --out ../sentinel-replay)
(cd aion && ../.venv/bin/python -m aion.domains.nexus demo)
(cd aion && ../.venv/bin/python -m aion.domains.sentinel request ../fixtures/sentinel/command-center/block.request.json)
```

The HTTP acceptance test expects the app and the loaded local projection to be running. Use `source .local-graph/env` before `.venv/bin/python tests/verify_graph.py` for a direct P3 graph check. Browser screenshots in `verification/screenshots/` were captured from the running app using local Chromium. The browser script takes a Chromium executable, path to the recorded HTML, screenshot directory and optional URL. It uses Python's third-party `websockets` package for DevTools. The screen itself and the core product need no browser automation dependency.
