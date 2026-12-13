# Knowledge events and replay

A `TemporalTransaction` contains a stable request ID and an ordered list of typed operations. A commit groups the actor ID, request ID, strictly increasing sequence, attempted and committed timestamps, and all events for the transaction. Each event retains a stable event ID, original request ordinal, ontology version, affected record IDs, evidence dependencies, typed operation payload and reason. Revisions carry their predecessor or affected claim ID. Status changes and retractions also record the prior status. Actor and time metadata on the commit apply to every event in it.

Event IDs are `evt:` plus SHA-256 of the UTF-8 domain ID, request ID and decimal ordinal separated by newlines. Exact retry with the same request ID, operation content and actor returns the existing commit. Conflicting reuse rejects. A different request cannot add a second occurrence of an existing record ID. Payloads in one commit are staged by dependency tier. Ontology registrations precede evidence and entities, claims follow them, and lifecycle operations run in request order after admissions. This allows same-commit references without creating intermediate readable knowledge states. Sequence ordering precedes event ordinal ordering and API readers see all events from each selected commit together.

| Operation | Committed meaning |
| --- | --- |
| `ontology_registered` | Explicitly catalog an immutable ontology version for the domain. |
| `evidence_recorded`, `evidence_revised` | Retain independently identified evidence and any predecessor link. |
| `entity_registered` | Record an entity in the named ontology scope. |
| `claim_recorded` | Record the original attributed assertion and its validity. |
| `claim_corrected`, `claim_superseded`, `claim_retracted` | Apply explicit visibility changes with preserved predecessors and citations. |
| `epistemic_status_changed` | Record a governed status change, including a dispute. |
| `disagreement_recorded` | Record an explicit relationship between independent conflicting reports under a declared policy. |

Exports are strict v3 JSON. The checksum is SHA-256 of the normalized export body without its checksum field. The canonical byte format uses UTF-8 sorted JSON keys, stable declared ordering and explicit default fields. An authorized replay into an empty store checks the domain, checksum, resource limits, sequence continuity, clock ordering, request uniqueness, operation metadata and the same admission rules as a new commit. The complete batch of imported commits is committed only if all checks pass. The checksum supports reproducibility and detection of accidental corruption. Anyone who can rewrite an export can recalculate it.

[EventLog schema](../../schemas/v3/EventLog.schema.json) · [Recorded synthetic history](../contracts/examples-v3/EventLog.json)
