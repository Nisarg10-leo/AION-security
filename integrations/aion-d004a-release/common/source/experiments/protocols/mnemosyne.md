# MNEMOSYNE engineering experiments

Run `python -m aion mnemosyne-experiments` in the pinned environment. The command uses both CORTEX synthetic domain bundles, a deterministic local clock and five successful commits per domain. It prints expected and observed outcomes, source fixture hashes, export and snapshot fingerprints, package versions and local elapsed time per check. Any mismatch returns a nonzero status.

| ID | Controlled check |
| --- | --- |
| M001 | Assert distinct publication, modification, retrieval, validity, ingestion-attempt and commit instants. |
| M002 | Reconstruct six prefixes and compare exact claim, evidence and version counts. |
| M003 | Compare a retroactive correction before and after its knowledge cutoff, including absence of its future evidence. |
| M004 | Observe a later withdrawal with the old claim and citations available in earlier history. |
| M005 | Verify that the independent report and its original attribution survive a different source's withdrawal. |
| M006 | Revalidate a canonical export into an empty store and compare bytes, 18 snapshots and a state diff per domain. |
| M007 | Compare exact lifecycle transitions, visible ID changes, scoped replacement and citation changes. |
| M008 | Run the same semantic and temporal code in both vocabularies and preserve the recorded version. |
| M009 | Stage one otherwise valid input with a claim referencing absent evidence and check that event bytes and view are unchanged. |

These are controlled engineering checks of temporal, integrity and reconstruction behavior. No downstream LLM reasoning improvement was measured.

[Recorded run](../results/mnemosyne-002.json)
