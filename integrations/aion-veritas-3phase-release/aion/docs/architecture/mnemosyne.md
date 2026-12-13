# MNEMOSYNE architecture

The reference store owns an append-only sequence of canonical in-memory commit bytes for one domain. This sequence is the authority. It has no persistent current-state cache. Queries and writes reconstruct temporary projections, and CORTEX validates the staged projection before a commit can become visible. The existing GENESIS and CORTEX ingestion paths remain available for standalone validation. Those paths do not produce MNEMOSYNE history.

| Component | Responsibility |
| --- | --- |
| V3 temporal contracts | Carry optional source timestamps, explicit valid boundaries, authorized operations, history, queries and event-backed state comparisons. Nested v1 and v2 records retain their original schemas. |
| `TemporalStore.commit` | Requires a trusted capability and actor. Checks request identity and stages operations in a fresh projection. Validates admitted data and atomically appends serialized events under one lock. |
| Ontology registry | Catalogs explicit ontology snapshots from committed registration events. Resolves checks by the recorded version. Registers versions without activating one. |
| CORTEX | Checks archived references, lexical types, signatures, source revision coherence, provenance and shape admission. Prior observations can still resolve citations after withdrawal. |
| `TemporalStore.query` and history methods | Reconstruct scoped data from the eligible event prefix. Apply a valid-time filter only after applying the knowledge cutoff. |
| `TemporalStore.diff` | Compares visible claim IDs and returns recorded transitions with evidence and event IDs. |
| `TemporalStore.export_log` and `replay` | Transfer bounded canonical event data. Restore requires authorization, validated replay and an empty destination. |

The write capability stays in trusted Python composition, and callers supply the authenticated actor outside source payloads. Import treats actor and timestamp fields as declared historical data. Validation checks structure, references, temporal rules and compatibility, while the operator or enclosing service remains responsible for authenticating an export. The store assumes trusted code inside the process.

There is no second authoritative database. Process termination destroys this reference state unless an export was separately saved by an authorized operator. A restored store repeats admission checks against its original registered ontologies. Its query results carry the same evidence, historic timestamps and event attribution. Replay validates each commit using the same admission path and makes the complete import visible only on success.

The request budget is 512 KiB and 256 operations. The log budget is 8 MiB, 512 commits and 4,096 committed operations. CORTEX retains its per-version 4,096-record and 8 MiB corpus budgets. Query and diff envelopes can be read up to 16 MiB. The reference implementation replays bounded histories in process. Production latency, authenticated tamper resistance and durable transactions require separate designs.

[Temporal semantics](mnemosyne-time.md) · [Events and replay](mnemosyne-events.md) · [Historical queries](mnemosyne-history.md) · [Revision policy](mnemosyne-revisions.md) · [State differences](mnemosyne-diff.md)
