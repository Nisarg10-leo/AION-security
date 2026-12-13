# MNEMOSYNE audit for SYNAPSE

The worktree started clean on local `main` at `92ca502`. Ubuntu 24.04.3 LTS under WSL2, Python 3.12.3 and pip 24.0 reproduced 275 passing tests in 4.14 seconds without network access. Ruff, mypy, dependency checks and the 18 published schemas passed. GENESIS, CORTEX and MNEMOSYNE engineering commands also exited successfully.

| Area | Finding |
| --- | --- |
| Confirmed replay defect | A valid request of 524,287 bytes expanded to 524,644 canonical bytes. The live writer committed it, but replay rejected the canonical request against its 524,288-byte limit. Both paths now apply the canonical budget. The two-domain regression asserts rejection before any commit. |
| Time and scope | Historical queries select a transaction prefix before valid-time filtering. Half-open supersession preserves left and right residual windows. Independent claim and evidence IDs survive another source's retraction. Existing tests cover cutoffs, ties, point boundaries, revision chains and replay. |
| Immutability and write authority | Commit bytes are authoritative and reads deserialize separate objects. The process-local capability gates commit and replay. Both paths check staged CORTEX admission, and malformed imports leave the destination empty. Reflective access to private Python state is outside the trust boundary. |
| Rejection and provenance | The CORTEX regression for the evidence integrity display passed. The temporal writer rejects changed IDs and returns a failing decision or exception without publishing events. Same-source duplicates remain observations rather than independent corroboration. SYNAPSE makes that distinction explicit in proof output. |
| Reasoning boundary | MNEMOSYNE records source assertions and declared disagreements. It supplies scoped validity and provenance but no proof of independence or truth. A read-only reasoning snapshot now obtains both ontology and claims from the same captured cutoff, including claim admission event IDs. |

V1–V3 schemas and examples retain their published wire format.
