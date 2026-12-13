# SYNAPSE engineering experiments

Run `python -m aion synapse-experiments` in the pinned Python environment. Each check runs in the library and garden vocabularies using the same rule and maintenance paths. The JSON output records source file and initial request fingerprints, ontology and rule hashes, initial claims, interventions, expected and observed results, versions and local elapsed times. A mismatch exits nonzero.

| ID | Controlled verification |
| --- | --- |
| S001 | Ground two decisions using typed source assertions and approved rules, then traverse a proof. |
| S002 | Withdraw the literal precondition and inspect invalidation of both conjunctive justifications. |
| S003 | Check continued support through the alternative backup and reuse of the unaffected component. |
| S004 | Withdraw the final backup and inspect transitive loss of decisions and followups. |
| S005 | Verify that recorded cyclic edges cannot sustain conclusions after grounding disappears. |
| S006 | Record new support and check restoration of the same conclusion ID. |
| S007 | Reconstruct before and after a retroactive correction and compare the unchanged early proof view. |
| S008 | Deactivate an approved rule in a new pin and recheck support using both pins. |
| S009 | Compare bases, supported conclusions and normalized proofs with the synchronous oracle for seven contexts per domain. |
| S010 | Replay each temporal history and compare its earliest complete reasoning projection. |
| S011 | Trigger controlled fact and traversal limits and verify explicit incomplete or truncated results and recovery. |

Generated rule-graph regression tests use seeds `19`, `73` and `211`. Within each seeded graph they vary intervention order and deactivate selected edges, comparing maintenance, reference closure and a separate reachability check. These engineering results establish behavior on the supplied fixtures. Downstream reasoning quality, source authenticity and operational performance were not measured.

[Recorded JSON](../results/synapse-003.json)
