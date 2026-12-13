# Milestone 002 completion report

## Repository, environment and CORTEX audit

The starting worktree was clean on local `main` at `38986f6`, with no configured remote. Work ran on Ubuntu 24.04.3 LTS under WSL2, Linux x86_64, with Python 3.12.3, pip 24.0 and Git 2.43.0. The pinned environment used Pydantic 2.14.4, RDFLib 7.6.0 and pytest 8.4.2. The dependency set was reused.

The initial network-isolated baseline reproduced **201 passed in 1.39s**, with zero failures and skips. Both GENESIS demos, C001–C006, Ruff, mypy, dependency verification and all 13 existing schemas passed. The audit reviewed both write paths, immutable identities, metadata detachment, candidate isolation, timestamp semantics and adapter compatibility. It confirmed a CORTEX diagnostic defect: verification of an older, stored evidence copy could conceal the failed integrity summary for a rejected replacement. Failed checks now retain precedence in the summary. The two-domain regression verifies the rejection and unchanged corpus. The original private GENESIS writer remains a trusted composition port. No supported raw CORTEX write bypass was found. [CORTEX audit](002-cortex-audit.md)

## Decisions and implementation

The authorized v3 store appends immutable commit bytes, sequences equal wall-clock timestamps and reconstructs ontology-scoped states from each selected prefix. Its clock independently records attempt and commit instants. Source dates and valid boundaries remain source-specific, including explicitly unknown validity. A correction or withdrawal preserves the original payload and citations. Scoped supersession preserves residual date windows. Independent reports retain their own source attribution and governed review is separate from source status.

Historical queries support transaction and valid-time cutoffs, record lineage and fingerprints. The evidence inventory is bounded by the knowledge cutoff. The comparator reports net visible changes, recorded transitions and changed citation sets. Export and replay use checksums, strict operation and continuity checks and the same CORTEX admission rules as a new write. Failed transactional operations and failed replays leave committed bytes untouched. [Architecture](../architecture/mnemosyne.md) · [ADR 0006](../decisions/0006-bitemporal-events.md) · [ADR 0007](../decisions/0007-temporal-revisions.md)

## Exact verification

The final code checks ran inside a network-isolated namespace.

| Command or check | Observed result |
| --- | --- |
| `python -m pytest -q -r s` | **275 passed in 4.09s**, 0 failed and 0 skipped. |
| `python -m ruff check .` | All checks passed with Ruff 0.17.7. |
| `python -m ruff format --check .` | 83 files already formatted. |
| `python -m mypy` | No issues in 36 source files with mypy 1.20.2. |
| `python -m pip check` | No broken requirements found. |
| `python -m aion.schemas --check` | Nine v1, four v2 and five v3 schemas verified. |
| Host draft 2020-12 check with jsonschema 4.10.3 | All 18 schema/example pairs validated. |
| `python -m aion cortex-experiments` | C001–C006 matched expected outcomes. |
| `python -m aion.demo` | Both GENESIS domain demos completed successfully. |

The tests exercise timezone normalization, interval boundaries, missing and future-effective validity, equal timestamps, concurrent exact retries, out-of-order source observations, generated revision and retraction sequences, malformed logs and rejection atomicity. Existing v1 and v2 schemas and examples are byte-identical to the CORTEX revision.

## M001–M009 observed results

The recorded run used five successful commits per domain plus a failed probe. Fixture setup took 0.042350 seconds. Elapsed values include both synthetic domains for each check.

| ID | Observed result | Seconds |
| --- | --- | ---: |
| M001 | In both domains, the January 1 validity start, January source dates and February 10 attempt and commit times remained distinct. | 0.005602 |
| M002 | Six prefixes reconstructed claim counts `0, 3, 3, 3, 4, 3` and evidence counts `0, 2, 3, 3, 4, 4` in each domain. | 0.021255 |
| M003 | The retroactive correction and its evidence stayed absent at the earlier cutoff. Later views used the correction at January 10 and excluded it at January 3. | 0.014373 |
| M004 | The corrected assertion ceased to be visible in its withdrawn scope. Its original and revised evidence remained available through history. | 0.014893 |
| M005 | The independent reported assertion survived with its original source and citation IDs. | 0.005025 |
| M006 | Each restored store reproduced the exact canonical export, 18 historical snapshots and its event-backed diff. | 0.187601 |
| M007 | Both diffs matched all 11 expected transitions, the exact visible delta, the supersession scope and two changed citation sets. | 0.013156 |
| M008 | The same path ran both vocabularies, retained their recorded claim versions and separated review from source status. | 0.008909 |
| M009 | A missing-evidence batch left both committed exports and current snapshots unchanged. | 0.026228 |

All nine matched their expected outcomes. The raw output includes fixture, export and final semantic state hashes. It measures the engineering properties of these synthetic histories. [Captured JSON](../../experiments/results/mnemosyne-002.json) · [Protocol](../../experiments/protocols/mnemosyne.md)

## Demonstration and integration

```bash
python -m aion mnemosyne-experiments
python -m aion temporal-query docs/contracts/examples-v3/EventLog.json docs/contracts/examples-v3/TemporalQuery.json
```

Both commands exited 0. The historical CLI result selected commit sequence 1 with the original library report, the independent report and the literal assertion, all still reported. It returned the two original evidence records. Its snapshot SHA-256 was `35230ff46e0092bf92970449d29f93c960b5008cc5a6088f6180849b1e101cdf`.

The temporal interfaces affect source normalization, temporal storage projections, ontology policy, context reads and evaluation fixtures. V3 adds a transaction, query, event log, snapshot and diff schema around existing records. Existing CORTEX adapter files continue to use v2. [Temporal migration](../contracts/mnemosyne-adapter.md) · [Team handoff](../../TEAM_INTEGRATION.md)

## Security, limits and recommended SYNAPSE scope

History and authorization are process-local. Process termination discards in-memory state unless an authorized export is saved. Hashes support reproducibility and corruption detection. They provide no authenticated tamper resistance. Source authenticity and semantic entailment remain unverified. Temporal shape maxima use definite overlaps, and unknown boundaries retain uncertainty rather than proving co-applicability. A withdrawal can leave a historical graph incomplete. Reconstruction cost grows with the bounded event history. Durable storage, authenticated service boundaries and performance on operational histories require separate validation.

SYNAPSE should define dependency identity against precise source events and claim revisions, authorize the handling of invalidated premises, and specify cycle and multi-support behavior. Use the existing correction and retraction fixtures for temporal replay regressions. Explicitly test that dependent status changes preserve independent support and cannot leak into prior knowledge views.
