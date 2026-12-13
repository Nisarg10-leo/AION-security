# Temporal integration for domain adapters

V3 is opt-in. The nine v1 and four v2 schemas retain their existing wire and ingestion semantics. CORTEX adapter directories, manifest checks and conformance commands are still supported. A migration feeds an existing v2 batch into separate typed v3 operations, registers its ontology explicitly and retains all existing v1 identity fields inside the nested records.

| Integration field | Mapping |
| --- | --- |
| Validity | Map actual source applicability into v1 valid time when fully representable, and use v3 explicit bounds for unknown endpoints or unlimited scope. Preserve entirely unknown validity rather than guessing from publication or ingestion. |
| Source chronology | Map source publication and source revision modification to their distinct optional fields. Map the acquisition instant to retrieval. Original source strings or precision hints may be retained in nested metadata. Keep the existing v1 recording field. |
| Transaction order | Leave attempted and committed timestamps to the trusted clock. Persist the returned commit sequence and event IDs alongside any downstream projection. Use the sequence to disambiguate equal wall-clock instants. |
| Stable source and evidence | Preserve original source ID, original record ID, snapshot ID or digest-only identity, optional digest and original content. A revised source item has a fresh stable evidence ID and an optional explicit predecessor operation. |
| Claim revisions | Keep immutable distinct claim IDs, source citations and evidence digests. Use the separate correction, exact-scope supersession, retraction and disagreement operations. Each revision references the historical claim it affects. |
| Query parameters | Use `known_at` and/or `through_sequence` for transaction visibility, `valid_at` for applicability, `unknown_mode` for uncertainty, and the recorded ontology version if only one vocabulary view is needed. |

The sample export starts with an original library assertion and a conflicting report from another source. Commit 2 records changed source bytes and a retroactive correction, commit 3 records a dispute and the explicit disagreement, commit 4 supersedes only a January window, and commit 5 retracts the remainder of the corrected assertion and registers another ontology version. A January 10 query at the first transaction cutoff recovers the original assertion and its evidence. The same valid-time query at a later cutoff observes the correction until withdrawal. The independent assertion remains separately attributed.

| Example | What it shows |
| --- | --- |
| [TemporalTransaction](examples-v3/TemporalTransaction.json) | A correction bundle with evidence revision, replacement and predecessor. Requires the initial sample commit. |
| [EventLog](examples-v3/EventLog.json) | Complete original, independent, retroactive, superseding and withdrawn fixture observations with commits. |
| [TemporalQuery](examples-v3/TemporalQuery.json) | Combined historical cutoff and valid instant. |
| [KnowledgeSnapshot](examples-v3/KnowledgeSnapshot.json) | Reconstructed records and provenance at that cutoff. |
| [KnowledgeDiff](examples-v3/KnowledgeDiff.json) | Exact transitions and changed citation sets between the first and fifth commits. |

Temporal mapping affects ontology research, normalization, future storage, context resolution and evaluation interfaces. The neutral core does not parse domain-specific source material. [V3 JSON Schemas](../../schemas/v3) · [V2 adapter conformance](cortex-adapter.md)
