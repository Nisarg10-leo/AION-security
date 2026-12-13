# SYNAPSE architecture

SYNAPSE computes logical support from a MNEMOSYNE snapshot and an explicitly pinned set of approved rules. Source assertions, ontology registrations and revisions remain in the authoritative temporal event history. Derived views and maintenance caches are rebuildable projections.

| Interface | Responsibility |
| --- | --- |
| `RuleRegistry.register` | Approve bounded v4 rule bytes against an exact ontology definition using the trusted capability. Return an immutable version and SHA-256 pin. |
| `RuleRegistry.deactivate` | Publish a new immutable rule-set version with selected rules disabled. Earlier pins remain available for reconstruction. |
| `TemporalStore.reasoning_snapshot` | Resolve claim admission IDs, eligible records and the exact ontology from one selected event prefix. |
| `prepare` and `reference` | Assemble an explicit context and compute the full positive closure in synchronous rounds. |
| `Maintenance.refresh` and `current` | Recompute affected predicate components with a worklist, report losses and publish a completed current view atomically. |
| `explain` | Traverse a generated typed view and return bounded proof, evidence and qualification metadata. |

The registry validates types, scope, predicate declarations and range restriction before executable approval. Rule bodies are data. Rules use declared predicates and a finite set of terms. The registry and session are process-local. Authenticated service composition must supply the approval capability and retain the exact registered programs and event history needed for replay.

Every view includes its knowledge fingerprint, cutoff sequence, exact ontology fingerprint, rule pin, valid-time query and trust policy. A session serves a completed result only for the snapshot it evaluated. If a later read finds changed knowledge, it reports `STALE`. Inference exhaustion publishes `EVALUATION_INCOMPLETE` without proof data for the affected view. A previous completed result remains attributable to its earlier context. The API does not treat a failed or stale view as a verified current conclusion.

[Reasoning fragment](synapse-fragment.md) · [Derivations and explanations](synapse-proofs.md) · [Maintenance](synapse-maintenance.md) · [Historical policy](synapse-history.md)
