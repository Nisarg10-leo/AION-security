# Historical reconstruction

Call `TemporalStore.query(TemporalQuery(...))` for the current or historical state. An omitted cutoff selects the latest commit prefix. The API captures canonical bytes consistently and reconstructs its working state from the eligible prefix. Queries never write. Each claim carries the version recorded when admitted. The registry view is rebuilt only from registrations in the prefix.

```json
{
  "schema_version": "3.0",
  "known_at": "2026-02-10T10:00:01Z",
  "valid_at": "2026-01-10T00:00:00Z",
  "unknown_mode": "exclude"
}
```

Use `through_sequence` to pin a historical prefix even when commits share one timestamp. A cutoff of sequence 0 produces an empty view. The optional ontology filter restricts projections to the requested recorded version. With a valid-time filter, `exclude` selects definite membership, `include` selects definite or possible membership, and `only` selects possible membership. Without a valid-time filter the query includes every still-visible claim, including future-effective and unknown-validity claims. Evidence and entities in the snapshot are the recorded inventory for the selected domain/version and transaction cutoff. A valid-time filter restricts claims and associated visible disagreement pairs. It leaves the evidence inventory available for citations and reconstruction.

`claim_history` follows correction and supersession links through the selected transaction prefix and returns ordered actor, event and timestamp records. `evidence_history` follows predecessor and successor evidence links. `claim_evidence_history` joins the recorded citations in a claim lineage to evidence revision history. These APIs use transaction cutoffs and retain withdrawals and earlier evidence. They do not invent valid time on an evidence record.

The snapshot fingerprint hashes normalized ontology identities and fingerprints, entity and evidence data, selected claim status and visibility windows, and visible disagreement records. It excludes the query parameters and selected sequence so equivalent reconstructed states have equal fingerprints. Registry fingerprints use the established CORTEX ontology normalization. Event export retains the original commit metadata separately.

```bash
python -m aion temporal-query docs/contracts/examples-v3/EventLog.json docs/contracts/examples-v3/TemporalQuery.json
```

The command validates the export into an isolated in-memory store and prints the selected snapshot. A malformed export or query yields exit status 2.
