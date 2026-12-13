# Milestone 001 completion report

## Initial state and GENESIS audit

The starting worktree was clean on local `main` at `caf29b4`, with no configured remote. Verification ran under WSL2 on Ubuntu 24.04.3 LTS, Linux x86_64, with Python 3.12.3, pip 24.0 and Git 2.43.0. The installed dependency lock was reused. Pydantic 2.14.4 and RDFLib 7.6.0 were used without new dependencies.

The baseline reproduced 117 passing tests in 0.35 seconds, zero failures or skips, and both GENESIS demos. The audit confirmed that the raw reference-store writer could bypass validated ingestion and that a legacy unknown-only result could imply a representation gap. The raw memory writer is now a private composition port. CORTEX preserves uncertainty using separate unknown, ambiguous and suspected-gap results. The v1 endpoint retains its historical result vocabulary for compatibility. The audit also verified evidence resolution in validated ingress, source-report status gates, time normalization, isolation, and published schema/example compatibility. [GENESIS audit](001-genesis-audit.md)

## Architectural decisions and functionality

CORTEX adds a versioned registry, input limits, immutable domain/version bindings, and portable Turtle definitions with named inheritance, disjointness and SHACL cardinalities. Candidate comparison checks added, removed and changed definitions and protects inherited constraints. It assesses the committed corpus without activating a candidate.

Capability-authorized batch ingestion atomically stages typed source records and checks identity, version, references, predicate signatures, provenance and explicit constraints. Committed records retain source metadata, recording time and epistemic status. The result records per-rule dispositions, evidence verification, claim dependencies and reasoned diagnostics. Quarantined and rejected operations leave committed state untouched.

The formal fragment supports named classes, object/datatype predicates, single domains and ranges, acyclic multiple inheritance, symmetric named disjointness, and direct-predicate SHACL minimum and maximum counts. Full OWL inference, imports, complex SHACL paths and arbitrary shape/query expressions are outside this fragment. Missing information yields a completeness or resolution diagnostic. It does not produce a negative claim. [Architecture](../architecture/cortex.md) · [Formal fragment](../architecture/cortex-fragment.md) · [Registry](../architecture/cortex-registry.md) · [ADR 0004](../decisions/0004-cortex-profile.md) · [ADR 0005](../decisions/0005-cortex-ingestion.md)

## Exact verification

The final checks ran inside a network-isolated namespace after dependencies had been provisioned.

| Command | Result |
| --- | --- |
| `python -m pytest -q -r s` | **201 passed in 1.39s**, 0 failed, 0 skipped with pytest 8.4.2. |
| `python -m ruff check .` | All checks passed with Ruff 0.17.7. |
| `python -m ruff format --check .` | 59 files already formatted. |
| `python -m mypy` | No issues in 28 source files with mypy 1.20.2. |
| `python -m pip check` | No broken requirements found. |
| `python -m aion.schemas --check` | Nine v1 and four v2 schemas verified. |
| Standalone draft 2020-12 verification with host jsonschema 4.10.3 | All 13 schemas and sample instances validated. |
| `git diff --check` and staged equivalent | No whitespace errors. |

The existing v1 schema and example files are unchanged. The expanded suite retains the original regression cases, with the deliberate legacy corruption injection now going through the private trusted port.

## C001–C006 observed experiments

Run `python -m aion cortex-experiments` from the repository root. The captured output includes SHA-256 for every adapter file and normalized ontology, environment versions, expected and observed dispositions, and elapsed times for the recorded local run. All six experiments matched their expected results.

| Experiment | Observed | Elapsed seconds |
| --- | --- | ---: |
| C001 Semantic correctness | Both initial batches validated and committed. Both invalid relationship probes were rejected. | 0.004869 |
| C002 Provenance integrity | Both identical replays validated. Missing evidence was quarantined. Wrong digests and changed content for the same source revision were rejected. New revisions and independently sourced contradictions were retained. | 0.003793 |
| C003 Gap discrimination | Both vocabularies distinguished unknown predicates, ambiguous mappings and a bounded suspected gap. Only the configured evidence-backed review flagged an extension for consideration. | 0.006344 |
| C004 Domain independence | Both used the same validator, each with three stored claims retaining `reported` status. | 0.002202 |
| C005 Isolation | Both authorized candidates validated. Both attempts without the write capability were rejected. The selected ontology fingerprint and corpus were preserved. | 0.002205 |
| C006 Adapter conformance | Both valid adapters passed. The malformed adapter returned digest mismatch, invalid domain/range, unresolved evidence and unsupported evidence. | 0.010103 |

[Experiment protocol](../../experiments/protocols/cortex.md) · [Recorded JSON](../../experiments/results/cortex-001.json)

## Demo and integration

```bash
python -m aion cortex-experiments
python -m aion validate-adapter domains/fixtures/library/cortex
python -m aion validate-adapter domains/fixtures/garden/cortex
python -m aion validate-adapter domains/fixtures/malformed
python -m aion.demo
```

The first command exited 0 with C001–C006 passing. Both valid adapters exited 0 with `VALIDATED`; the malformed adapter exited 2 with `REJECTED` and the recorded diagnostics. The legacy demo exited 0, retained three claims per domain, rejected unauthorized proposals, and confirmed candidate isolation.

CORTEX adds v2 adapter manifest, ontology snapshot, batch and decision contracts around unchanged v1 records. Source content and metadata are carried through their v2 envelopes. Direct callers of the raw v1 memory setters should migrate to validated ingestion. The v1 `KnowledgePipeline` constructor remains supported. [Team handoff](../../TEAM_INTEGRATION.md) · [Migration and conformance](../contracts/cortex-adapter.md)

## Limits and scope for Milestone 002

CORTEX is an in-process reference kernel with capability checks and bounded local inputs. Source authenticity and entailment remain unverified. Decision retention, durable authentication and authorization, portable filesystem admission and production isolation require service design. Cardinalities are evaluated across the selected staged view without temporal overlap. Research questions about schema usefulness on real domain data, entailment review and downstream reasoning accuracy remain open. The observed results establish engineering behavior for the supplied fixtures.

For Milestone 002, define durable transaction and provenance history semantics, explicit time-indexed snapshots, and conformance tests for immutable replay and source revisions. Agree on the trust boundary and migration interfaces with the graph and ingestion owners before implementing a persistence adapter. Ontology activation, truth maintenance, agent workflows and deployment are outside the CORTEX commit.
