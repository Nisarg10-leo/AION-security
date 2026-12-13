# VERITAS team integration contract

## Interface and proofs

Use local Python with the checked adapter, the authorized MNEMOSYNE log and the read-only handler. All successful responses retain the selected sequence, valid time, snapshot fingerprint, released ontology fingerprint, policy and SYNAPSE rule pin. Evidence references include claim, evidence and source record IDs, revision and source observation time. The model consumes the recorded scope and semantics while an authorized human remains responsible for operational decisions.

[Request schema](integration/Request.schema.json) · [Response schema](integration/Response.schema.json) · [Per-operation schema entry points](integration/Operations.schema.json)

| Operation | Required query fields in addition to scope | Result and verified examples |
| --- | --- | --- |
| `assess_exposure` | `assessment_id` | Exact release and asset relevance, evidence, derived IDs and scoped exposure outcome. [Request](integration/assess-exposure.request.json) · [Response](integration/assess-exposure.response.json) |
| `assess_risk_decision` | `decision_id` | Owner/expiry, recorded pins, reviewed assumptions and current assessment. [Request](integration/assess-risk-decision.request.json) · [Response](integration/assess-risk-decision.response.json) |
| `list_affected_decisions` | `before_sequence` | Decision changes and causal event IDs between equal valid-time scopes. Empty changes means no existing decision report changed in that scope. [Request](integration/list-affected-decisions.request.json) · [Response](integration/list-affected-decisions.response.json) |
| `explain_decision_change` | `before_sequence`, `decision_id` | Old/current status and evidence, invalidated assumptions, remaining independent support, asset and review action. [Request](integration/explain-decision-change.request.json) · [Response](integration/explain-decision-change.response.json) |
| `reconstruct_historical_assessment` | `decision_id` | Decision view as of the named cutoff and valid time. [Request](integration/reconstruct-historical-assessment.request.json) · [Response](integration/reconstruct-historical-assessment.response.json) |
| `evaluate_defensive_options` | `request.actions`, `required_assessment_ids`, `max_downtime_minutes`, `max_cost_units`, `downtime_model`, optional `compatible_pairs` inside `request` | In-memory alternatives, conditional recommendation or `NO_FEASIBLE_OPTION`, verified effects and unresolved scope. [Request](integration/evaluate-defensive-options.request.json) · [Response](integration/evaluate-defensive-options.response.json) |

The `scope` object has RFC 3339 `valid_at` and exact `through_sequence`. The request limit is 64 KiB. Replay uses the published v3 event log size cap. `INVALID_REQUEST` covers malformed operation payloads and inconsistent option scopes. `UNKNOWN_ID` covers unavailable typed IDs. `UNAVAILABLE_SCOPE` means the specific sequence was not available. `INCOMPLETE` communicates invalid, unverifiable or bounded incomplete history. Errors carry no partial result. A successful assessment may separately abstain because evidence is missing or contradictory. Decision-change comparison tracks scoped assertions and provenance changes even when the decision retains support. The current change-report interface compares decisions present at both cutoffs.

```bash
python -m aion.domains.veritas request domains/cybersecurity/veritas/integration/explain-decision-change.request.json
```

For embedding, validate the adapter with `vocabulary.checked_index(path)`, replay authorized v3 bytes into `TemporalStore`, then use `Session(store, index)` and `api.handle(session, wire)`. The incremental consumers use `session.tracker(valid_at).refresh()` and carry its `reassessed` IDs to PREVENT. Where a business instant changes, use a new tracker or explicit historical scope so all freshness and expiry predicates are reevaluated.

## PREVENT gate

The approved local catalog uses `prevent.1` and a typed allowlist. Clients send only an ID and a scope. They supply neither executable code nor arbitrary graph deltas. `prevent.gate(session, catalog, request)` is the read-only integration call. `GuardrailTracker.refresh(frame, decisions, reassessed)` updates its rebuildable lifecycle view. For replay of a guardrail history, refresh in ascending sequence at a fixed valid time and explicitly evaluate later world-valid instants for expiry. Historical guard IDs are stable across revisions. Each immutable record carries the hash of its contents, source evidence, evaluation fingerprint and freshness deadline.

[Catalog schema](prevent/Catalog.schema.json) · [Gate request schema](prevent/GateRequest.schema.json) · [Gate result schema](prevent/GateResult.schema.json) · [Guardrail schema](prevent/Guardrail.schema.json)

| Gate state | Mock CI exit | Meaning |
| --- | ---: | --- |
| `PASS_UNDER_MODELED_POLICY` | 0 | Every affected modeled invariant is preserved, or the approved entry declares no modeled policy effect. |
| `BLOCK_UNDER_MODELED_POLICY` | 3 | At least one mandatory invariant has an evidenced modeled violation. |
| `REVIEW_REQUIRED` | 4 | Current owner decision or policy cannot authorize the evaluated change, for example because the acceptance expired. |
| `INSUFFICIENT_EVIDENCE` | 5 | The affected scope, mapped change or required supporting input cannot be verified. |

An out-of-catalog proposal with an available cutoff carries that snapshot and an unsupported-scope explanation. A request whose snapshot cannot be constructed has a null context and insufficient-evidence status. Use the [blocking example](prevent/gate-before.response.json) and [later passing example](prevent/gate-after.response.json) to integrate a local mock check. A retired condition can reactivate after support loss.

## Downstream work

| Workstream | Required integration artifact |
| --- | --- |
| Data engineering | Licensed frozen source revisions with canonical identity, explicit independence families, per-deployment control tests and scope, and separately reviewed proposed-change catalog entries. |
| Graph | Idempotent projection keyed by ontology, sequence, asset, effective validity and claim/event identity. Rebuild Neo4j from the authorized ledger and derive guardrails with the same catalog and pinned policy. Supply replay parity for guardrail history and explanations. |
| Context and command center | Resolver for exact decision, asset and approved change IDs with visible evidence age, scope, and review outcomes. The supplied commands and schemas work in the existing command center or CI mock. |
| Read-only agent | Registry of typed operations and errors with fixture transcripts. Optional language assistance can interpret intent and summarize structured outputs. Keep policy decisions deterministic and preserve source citations verbatim in the tool response. |
| Independent evaluation | Frozen held-out changes, source independence ground truth, benchmarks for rare outcomes/stale and conflicting sources, and a separately held answer key. |

No authorized source publisher or production CI integration is included in the synthetic vertical slice.
