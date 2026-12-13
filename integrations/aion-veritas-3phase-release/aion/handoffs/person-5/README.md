# Person 5 · Local command-center integration

The `dashboard.1` facade wraps the released VERITAS/PREVENT models. Load and reset choose cutoff 2 of either frozen log. Keep the returned `state` object in the UI. The accepted event cursor reveals only the next exact transaction in that immutable fixture. Historic accepted commits and approved catalog entries are the sole operations available for this reference. The cursor never becomes a source of truth.

| Operation | Input and output |
| --- | --- |
| `load`, `reset` | Choose `state.scenario` of `prevent` or `veritas`. Return initial decisions and the next accepted request ID. |
| `graph` | Return the actual MNEMOSYNE graph data and pinned SYNAPSE view. Claims contain node IDs, predicate IRIs and typed objects. Use the Neo4j projection in the separate Person 3 handoff for a graph store. |
| `decisions` | Read all scoped decision and exposure assessments with evidence. |
| `guardrails` | Replay the PREVENT projection from cutoff 2 through the selected cutoff. Return current guardrails, immutable revisions and gate evaluations. |
| `evaluate_change` | Supply `change_id`. Return the actual typed PREVENT gate result. |
| `replay_event` | Supply `accepted_request_id` equal to the next ID displayed. Return original commit, new cursor, resulting decisions and decision-change records. |
| `historical_decision`, `mitigation`, `analytical` | Embed the existing `veritas.1` request in `analytical`. Analytic cutoff must be within the selected cursor. Preserve the inner result context and errors. |

From `common/source`, use the examples as executable requests.

```bash
python -m aion.domains.convergence request ../../person-5/examples/load.request.json
python -m aion.domains.convergence request ../../person-5/examples/replay-accepted.request.json
python -m aion.domains.convergence request ../../person-5/examples/guardrails.request.json
```

In Python, import `Runtime` and `DashboardRequest` from `aion.domains.convergence.runtime`. Construct with the checked adapter path and scenario then call `operate`. Or call `handle(adapter, wire)` for bounded JSON bytes. Compare actual results with the adjacent example responses. Response schema and request schema are under `../common/schemas`.

Outer errors are `INVALID_REQUEST` for schema or argument errors, `UNAVAILABLE_SCOPE` for an unavailable cutoff, `EVENT_MISMATCH` for an incorrect next accepted ID and `INCOMPLETE` for fixture or scope failure. The CLI exits 2 on these or an inner analytic error. Keep gate statuses distinct from transport errors. A proposed-change block is a valid D004-A response. The existing PREVENT mock CI uses its own policy exit codes 0, 3, 4 and 5.

**Acceptance artifact** Supply runnable dashboard fixtures and transcripts for load/reset, graph, decision review, automatic guardrails, controlled event replay, historical results, mitigation and block/pass transitions. External APIs and LLMs are absent from this reference workflow.
