# AION — VERITAS | Person 5 non-UI work brief

## Mission

Build Person 5's non-UI controller and integration layer for AION/VERITAS. The team lead owns the command-center UI. P5 uses an optional local LLM only to select one approved operation, then sends a P5-constructed request through the pinned D004-A runtime and preserves its real result for the lead and Person 6.

The product question is whether a previous risk-acceptance decision remains supported after evidence or infrastructure changes. AION Core owns that assessment and the mitigation optimizer. P5 coordinates only the approved local workflow.

## Ownership boundary

Use the supplied D004-A `dashboard.1` facade, schemas, examples, and local `Runtime` as the current source of truth. P5 may load a canonical synthetic history, dispatch validated dashboard requests, and replay the exact next accepted fixture transaction named by the runtime cursor. Keep the returned engine result unchanged.

The local LLM returns only a fixed operation name or abstains; it cannot provide Core arguments, prose answers, risk findings, evidence, or remediation. Person 4 owns task resolution, and the supplied library-domain `StructuredTask` example does not map analyst intent to VERITAS operations. Obtain that mapping before connecting resolved tasks.

P5 does not implement the ontology, graph, semantic validation, temporal memory, truth maintenance, risk decision engine, or counterfactual optimizer. The lead builds the UI. P5 does not add events, arbitrary graph queries, graph writes, exploit execution, or production remediation.

## Inspect before further integration

Use `integrations/aion-d004a-release/` as the pinned source snapshot. It identifies source commit `7770016508d4de483c6ea40b2d86f8d4d9bd1c46`. The archive's package manifest was checked for internal hash consistency, but its release tests have not been rerun in this workspace. If the lead has a newer source branch, obtain its pin and schemas before changing adapters.

Use `person-5/README.md`, paired requests/responses, `common/schemas/DashboardRequest.schema.json`, `DashboardResponse.schema.json`, the `Runtime` implementation, and the VERITAS integration contract. Do not invent wire fields, statuses, or P4 task mappings.

## Deterministic controller behavior

1. Create a runtime over the approved local adapter and scenario.
2. Load the frozen VERITAS or PREVENT history.
3. Dispatch only requests validated against `dashboard.1` and the embedded `veritas.1` contract.
4. If explicitly advancing a fixture, use only the exact `next_accepted_request_id` from the last successful runtime response.
5. Stop on transport/fixture errors or when the returned cursor has no next event.
6. Preserve engine evidence, uncertainty, provenance, and pins for the lead and Person 6.

The replay cursor is not authoritative state; P5 must send the state returned by the runtime. No loop may synthesize or skip fixture transactions. D003 options are hypothetical recommendations and are not applied.

## Security and operation constraints

- Do not use a hosted LLM or allow model-supplied arguments. Keep model output to the closed operation enum; deterministic code validates and dispatches it.
- No arbitrary Cypher/SPARQL, graph writes, synthetic events, retries, or production changes.
- No risk judgment outside the Core result.
- Use the pinned Python 3.12 dependency lock on a compatible Linux environment when setting up the source.
- Keep the lead's UI separate; provide stable operations and exact responses.
- Person 6 owns independent holdouts and scoring; do not treat release development examples as held-out evaluation.

## Open handoffs

- **Lead:** expected UI call flow and boundary; UI implementation remains lead-owned.
- **Person 4:** VERITAS task resolution and approved task-to-operation mapping.
- **Person 3/Core:** approved read-only projection for Person 2's CORTEX batches and v3 transaction history; Neo4j parity/profile if graph storage is required.
- **Person 2:** provenance-preserving mapping for the separate orders fixture if required.
- **Person 6:** independent held-out cases and run manifest.

See [lead handoff review](docs/LEAD_HANDOFF_REVIEW.md) and [P5 setup](docs/P5_NON_UI_SETUP.md).
