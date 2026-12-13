# CORTEX audit for MNEMOSYNE

The starting worktree was clean on local `main` at `38986f6`, with no Git remote. On Ubuntu 24.04 LTS under WSL2 x86_64, Python 3.12.3 and pip 24.0, the complete offline baseline reported 201 passed in 1.39 seconds, zero failed and zero skipped. Ruff, mypy, the dependency check and all thirteen schema checks passed. C001–C006 reproduced their expected outcomes. Both GENESIS fixture demos also ran successfully.

| Area | Observation and disposition |
| --- | --- |
| Supported write boundary | CORTEX requires a token at ingest and retains rejected batches outside the corpus. The original GENESIS writer is private and can inject state under trusted test composition. Python code with access to private state is inside the process trust boundary. No supported raw-write bypass was identified in CORTEX. MNEMOSYNE uses the same temporal validation path for normal writes and replay, with no raw append API. |
| Record mutability, isolation | CORTEX parses submitted bytes, swaps the staged corpus under lock and deep-copies mutable metadata in read views. Registry declarations are frozen, and candidate assessment leaves the selected version and corpus intact. In-process reflection lies outside this guarantee. |
| Record and source identity | Canonically identical replays retained one record. A changed stable ID or changed digest for one source revision rejected the batch. Distinct source snapshots and independent assertions remained separate. |
| Confirmed defect | Replaying a batch with different evidence content under an existing ID correctly rejected it, but claim verification replaced the failed attempt's integrity display with the stored copy's verified state. This masked failure in the summary. The correction gives a failed integrity check precedence and adds a regression in both vocabularies. |
| Temporal boundary | V1 normalizes timestamps to UTC and distinguishes unknown validity from open intervals. Its adapter-supplied `recorded_at` is not a store-generated commit timestamp. Publication, modification, retrieval, ingest attempt and commit were not individually modeled in the CORTEX writer. MNEMOSYNE adds these fields without reinterpreting existing v1 values. |
| Compatibility and conformance | Existing adapter and semantic checks reproduced across both synthetic adapters and the malformed fixture. V2 wraps existing v1 records. V1 and v2 artifacts remain unchanged. V3 introduces an explicit opt-in history API rather than modifying a team-owned adapter contract. |

CORTEX remains a supported reference ingestion interface. Only writes made through the new temporal interface participate in MNEMOSYNE historical reconstruction.
