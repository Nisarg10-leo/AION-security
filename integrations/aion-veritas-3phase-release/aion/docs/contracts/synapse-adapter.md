# SYNAPSE integration contract

V4 adds `RuleSet`, `ReasoningView` and `Explanation`; V1–V3 retain their wire format. These are synthetic, schema-validated examples. To reproduce the example fixture and its pins, run `python -m aion synapse-experiments`.

| Workstream | Validated example and handoff |
| --- | --- |
| Cybersecurity ontology and rule owners | Supply an ontology-scoped, versioned `RuleSet`, including confirmed predicate signatures, narrow variable types and rule provenance. The library example shows an evidence-checked relationship and an explicit condition leading to a review marker. Applied semantics remain with domain owners. [RuleSet](examples-v4/RuleSet.json) |
| Neo4j infrastructure | Preserve opaque claim, event, conclusion, derivation and rule IDs. The example view relates conclusion IDs to normalized justifications and to base admission events. Use a rebuildable graph projection derived from the authoritative event history and rule pins. [ReasoningView](examples-v4/ReasoningView.json) |
| Context resolution | Select ontology version, `known_at` or sequence, valid instant, uncertainty policy and exact rule pin. Keep the returned context and include only suitable support for the planned context. [Example query](examples-v3/TemporalQuery.json) · [Reasoning context](examples-v4/ReasoningView.json) |
| Vulnerability impact agent | Consume only a compatible complete view. Carry qualification and citation identities forward, and handle unsupported or incomplete results explicitly. The explanation fixture shows grounded and recursive paths with source provenance and a traversal status. [Explanation](examples-v4/Explanation.json) |
| Independent evaluation harness | Run full recomputation and compare normalized bases, supported conclusions and justifications with the maintained results before and after interventions. Use the published experiment fingerprints and explicit rule pins. [Recorded checks](../../experiments/results/synapse-003.json) |

In trusted Python composition, call `RuleRegistry.register(data, ontology, approval_token=token)` and save the returned pin. For one-off evaluation call `reference(prepare(store, query, registry, pin))`. For ongoing current views create `Maintenance(store, query, registry, pin)`, refresh after committed changes, then check `current()` for freshness. Use `explain(view, conclusion_id)` on a locally evaluated or otherwise trusted view. The affected and invalidated entries supply operators with recorded support changes. Deactivation creates a new pin. Use separate rule governance at the application boundary, and preserve the old pin for repeatable historical evaluation.

[Rule schema](../../schemas/v4/RuleSet.schema.json) · [View schema](../../schemas/v4/ReasoningView.schema.json) · [Proof schema](../../schemas/v4/Explanation.schema.json)
