# SYNAPSE audit for PLASTICITY

The starting worktree was clean on local `main` at `d172607`, with no remote configured. Python 3.12.3 and pip 24.0 on Ubuntu under WSL2 reproduced 322 passing tests in 5.40 seconds offline, with zero failures and skips. Ruff, mypy, dependency checks, all 21 schemas, both GENESIS demos, and all 26 CORTEX, MNEMOSYNE and SYNAPSE engineering experiments passed.

| Review area | Observation |
| --- | --- |
| Confirmed defect | Deleting the justification pointers from a supported conclusion in a valid v4 example still allowed the view to parse. `explain` returned `SUPPORTED` with zero derivations. V4 runtime checks now require linked, resolved and grounded proofs. The published wire schema and examples are unchanged. |
| Rules and history | SYNAPSE requires the exact ontology version and fingerprint. Its pins are immutable. MNEMOSYNE captures ontology and assertions from one event prefix. PLASTICITY freezes the actual sequence and revalidates unchanged rule definitions under an isolated ontology pin. |
| Cycles and shared sources | Existing tests independently check graph reachability and alternative proof preservation. Proof source identities and derivation counts do not establish independent evidence. PLASTICITY takes observed source evidence from MNEMOSYNE and never imports derived evidence. |
| Incomplete views | SYNAPSE withholds partial data when resource budgets are exceeded. PLASTICITY treats incomplete mandatory reasoning as a failed gate, including for the baseline. |
| Fingerprints and isolation | Snapshot fingerprints include ontology fingerprints, visible records and statuses. Query and sequence remain explicit context fields; archived claims and events remain in MNEMOSYNE. Candidate evaluation preserves those separate identities and reconstructs prior views under the original pin. |
| Replay and diagnostics | The canonical request-size regression and cutoff tests passed. Existing CORTEX diagnostics supply source and structural context, but an unknown IRI alone does not establish a schema gap. |

Wire proof consistency is a structural check. Externally supplied view bytes do not authenticate the producer or prove that an approved program ran.
