# Person 5 non-UI setup and integration checklist

## Scope for this phase

The team lead owns the command-center UI. P5's deterministic controller targets the pinned D004-A runtime. An optional local Ollama planner maps a task to one fixed operation (`decisions`, `graph`, `guardrails`, or `review_next_event`) or abstains. The model supplies no Core arguments; P5 constructs and dispatches the validated `dashboard.1` request.

This is an action path through AION, not an independent risk-decision engine. It does not create a new event, apply a mitigation, write to a graph, or change production infrastructure.

## Pinned integration surface

The release is extracted at `integrations/aion-d004a-release/` and identifies source commit `7770016508d4de483c6ea40b2d86f8d4d9bd1c46`.

- Runtime and typed models: `common/source/src/aion/domains/convergence/runtime.py`
- Request/response wire schemas: `common/schemas/DashboardRequest.schema.json` and `DashboardResponse.schema.json`
- P5 usage contract and paired transcripts: `person-5/README.md` and `person-5/examples/`
- VERITAS operations and evidence semantics: `common/source/domains/cybersecurity/veritas/INTEGRATION.md`

The local P5 seam is in `src/aion_person5/ports.py`; the controller is in `src/aion_person5/controller.py`. It imports the AION runtime only when opened or when constructing a dashboard request. The caller must use the release's Python 3.12 environment and dependency lock.

## Controller behavior

- `Person5Controller.open(adapter, scenario)` constructs the pinned `Runtime` for `veritas` or `prevent`.
- `load(scenario)` submits the exact `dashboard.1` load request.
- `dispatch(request)` forwards a validated request to `Runtime.operate` without rewriting the result.
- `replay_next(response)` reads the returned state and `next_accepted_request_id`, then submits one `replay_event` request for that exact ID. It stops on an error, absent state, or no next event.
- `review_next_event(response)` performs that bounded replay, refreshes decisions, and asks Core to explain each decision change returned by the replay.
- The cursor remains in the returned dashboard state. P5 stores no competing cursor or source of truth.

Supported operations and exact inputs are defined by the vendored P5 walkthrough and JSON Schemas. They include read operations, approved PREVENT catalog evaluation, exact fixture replay, historical assessment, and D003 defensive-option evaluation. A mitigation result is hypothetical; it is never applied here.

Run the first local VERITAS review with `.venv/bin/python scripts/p5_review_demo.py`. It uses only the pinned synthetic log and prints engine-derived decision states and change explanations.

## Optional local LLM router

The local model routes task text to a closed operation set. It cannot supply Core arguments or conclusions. Read [LLM action router](LLM_ACTION_ROUTER.md) for model setup and the gated fixture-advance command.

## Needed handoffs

| Owner | Required input to finish the next layer | P5 handoff |
| --- | --- | --- |
| Team lead | UI-to-controller boundary and the operation flow the UI expects | Stable non-UI controller calls and unchanged D004-A responses |
| Person 4 | Current VERITAS task schema/resolution path and approved task-to-operation mapping | P5 accepts resolved tasks and dispatches only mapped operations |
| AION Core / D002 / D003 | Any newer pinned release, schema change, or updated operation examples | P5 tracks the new pin and preserves response meaning |
| Person 3 | Approved Neo4j profile/parity results if the UI later needs a graph store | P5 uses only the approved projection; no arbitrary Cypher |
| Person 2 | Versioned P2 CORTEX/v3 handoff revisions and provenance | Source-grounded knowledge inputs through approved Core/P3 reads |
| Person 6 | Independent holdout cases and run-manifest format | Reproducible outputs; P6 owns scoring and answer keys |

The lead ZIP's P5 examples include a `StructuredTask` only for a separate library-domain contract. Person 2's repo also carries that general schema, but neither defines how an analyst question maps to a VERITAS/PREVENT operation. Person 4 must supply that mapping.

## Knowledge and provenance use

Use Person 2's bundle for source-grounded vulnerability/weakness/technique records through Core/P3's read path. Use the D004-A synthetic VERITAS/PREVENT fixture for the current controller demo. Preserve evidence, source identity, time context, ontology fingerprints, and rule pins. These histories and catalogs are separate; P2's transaction requests are not D004-A dashboard events.

See [knowledge and provenance plan](KNOWLEDGE_AND_PROVENANCE.md) and [lead handoff review](LEAD_HANDOFF_REVIEW.md).

## Setup boundaries

The pinned dependencies, AION source package, and P5 package are installed in `.venv` using macOS arm64 Python 3.12.4. The local fixture demo succeeded and the D004-A suite passed 414 tests on this Mac. The optional LLM path uses a locally hosted Ollama model. The release README specifies Linux; this records the exercised Mac workflow. Recreate the Python environment from the project root with:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r integrations/aion-d004a-release/common/source/requirements-genesis.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps integrations/aion-d004a-release/common/source
.venv/bin/python -m pip install --no-build-isolation --no-deps .
```

The local P5 fixture demo succeeded and the D004-A suite passed 414 tests. These are engineering checks, not P6 evaluation. The local LLM adapter is implemented as an optional path; no production task resolver, hosted model, UI, or Neo4j service is integrated.

## Completion criteria for the current P5 base

- Use the pinned D004-A runtime and dashboard schemas.
- Return actual runtime results and preserve their context/provenance.
- Replay only the exact next accepted event and stop on errors.
- Use the LLM only to select a closed-set operation; Core retains risk decisions and P5 never applies remediation.
- Get an approved P4 task-to-operation mapping before making the controller choose operations from analyst intent.
- Hand the lead and Person 6 only versioned, reproducible outputs.

## Explicitly out of scope

UI implementation, ontology/knowledge-graph construction, risk-decision logic, temporal reconstruction, arbitrary database queries, graph writes, event creation, applying mitigations, exploit execution, and production changes.
