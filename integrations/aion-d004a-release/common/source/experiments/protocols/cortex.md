# CORTEX engineering experiments

Use the pinned environment from the repository root and run `python -m aion cortex-experiments`. The command executes the following cases against the checked-in synthetic bundles. It emits JSON with fixture byte hashes, normalized ontology fingerprints, software versions, predeclared expectations, observed outcomes and measured wall-clock durations. It returns a nonzero status if any experiment differs from its expectation.

| ID | Controlled change | Expected behavior |
| --- | --- | --- |
| C001 | Ingest the inherited-type fixture then supply an invalid relationship. | Valid batch commits and wrong object class is rejected. |
| C002 | Replay the same records, omit evidence, change source content and submit a distinct snapshot. | Exact replay, missing-reference quarantine, digest and snapshot conflict rejection, new revision retained, independent reports preserved. |
| C003 | Present one unknown predicate under no mapping, multiple mappings, and a trusted bounded gap review. | Distinct unknown, ambiguous and suspected gap dispositions. Only the reviewed case advises considering an extension. |
| C004 | Run the same validation code on library and garden. | Both are structurally valid and preserve reported epistemic status. |
| C005 | Assess a new candidate, then try without the capability. | Authorized candidate validates, unauthorized assessment fails, and base fingerprint and corpus are unchanged. |
| C006 | Run conformance on two good adapters and one malformed adapter. | Both good bundles validate and the malformed bundle gives actionable record-level diagnostics. |

These experiments test engineering invariants with synthetic data. They do not measure reasoning quality, source authenticity or real-world truth. Timing observations describe this local run.

[Recorded run](../results/cortex-001.json)
