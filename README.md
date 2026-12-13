# AION — VERITAS | Security Command Center & Person 5 Integration

## Quickstart (Clone & Run Everything)

Prerequisites: **Git**, **macOS** (with Homebrew if Python 3.12 / Java / Ollama are not installed yet) or **Linux / Windows WSL2**.

```bash
git clone https://github.com/Nisarg10-leo/AION-security.git
cd AION-security
./start.sh
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/), create a local account, and scan any public GitHub repository URL.

On first launch, `./start.sh` automatically sets up the full local stack (so no extra commands are needed):

1. **Python 3.12 runtime**: Creates `.venv` and installs all pinned backend dependencies.
2. **Neo4j 5.26.35 Knowledge Graph**: Provisions Java 21 (if missing), downloads and verifies Neo4j (`127.0.0.1:17687`), loads SENTINEL projections, and starts the graph database.
3. **Local LLM (Ollama `qwen3.5:2b-q4_K_M`)**: Installs Ollama (if missing), starts loopback serving on `127.0.0.1:11434`, and pulls `qwen3.5:2b-q4_K_M` into `.models/ollama/`.

If you want to pre-download everything before starting the server, run `./bootstrap.sh` first. If either Neo4j or Ollama cannot be installed in a restricted environment, the app still starts cleanly using its ontology-validated in-memory graph and deterministic OSV remediation guidance.

## Direction

AION/VERITAS checks whether earlier security risk decisions remain supported as evidence and infrastructure change. Its authoritative ontology, temporal reasoning, evidence validation, risk decisions, and mitigation optimization belong to AION Core and the relevant subsystem owners.

The team lead owns the command-center UI. P5 owns the **non-UI controller and integration boundary** behind it. P5 now has an optional loopback-only local LLM planner that selects from a small fixed set of operations. It does not generate risk conclusions or evidence.

## P5 controller scope

The lead supplied a pinned D004-A release with the actual `dashboard.1` facade, schemas, and local request/response examples. P5 now targets its `Runtime` operations rather than an invented generic AION API.

`Person5Controller` can load a frozen VERITAS/PREVENT scenario, forward an approved dashboard request, and replay exactly the next accepted transaction returned by the runtime. For VERITAS it can then refresh decisions and request Core explanations for reported decision changes. It preserves runtime responses and stops on errors or the end of the fixture log. It does not calculate risk, create events, write a graph, or apply a mitigation.

The deterministic controller remains the executor. The local LLM may select one supported operation; P5 validates the selection and builds the Core request. This is a bounded one-step planner, not a full autonomous controller. P4's VERITAS task-resolution contract and task-to-operation mapping are still needed for resolved-task integration.

## Lead handoff

The archive is extracted under `integrations/aion-d004a-release/`. See [lead handoff review](docs/LEAD_HANDOFF_REVIEW.md) for its pinned commit, integrity check, supported operations, controller changes, and remaining integration gaps. The archive's `person-5/README.md` and examples are the authoritative D004-A integration reference for this workspace.

The P5 local controller demo uses D004-A's built-in synthetic VERITAS/PREVENT logs. Person 2's source-grounded bundle is a separate knowledge input. The older orders scenario and raw OSV/NVD samples are supplemental and not mapped to either bundle.

## Optional local LLM planner

P5 includes a loopback-only Ollama router that chooses one bounded operation or abstains. It never provides risk conclusions or arguments to Core. See [LLM action router](docs/LLM_ACTION_ROUTER.md) for setup, constraints, and the demo command.

## Person 2 knowledge handoff

Person 2's repo is checked out at `integrations/aion-data-eng/`. Its reusable D001/VERITAS bundle includes CORTEX v2 adapters, seven MNEMOSYNE v3 transactions, and a `prevent.1` catalog. See [Person 2 handoff review](docs/PERSON2_DATA_HANDOFF.md). Use that source-grounded knowledge through Core/P3's approved read path. Keep its transactions and catalog separate from D004-A's built-in synthetic demo history.

## Runtime setup reference

The lock and both packages are installed in `.venv` using macOS arm64 Python 3.12.4. The P5 fixture demo and the D004-A suite (414 tests) have run successfully. The optional LLM route uses Ollama on loopback with Qwen3.5 2B; it needs no hosted API key. The lead-owned UI and Neo4j service are not part of this component.

Run the local workflow with `.venv/bin/python scripts/p5_review_demo.py`. See [P5 non-UI setup](docs/P5_NON_UI_SETUP.md) for exact handoffs and [Person 5 judge preparation](PERSON5_JUDGE_PREP.md) for the role explanation.
