# Milestone 004 completion report

## Starting state and SYNAPSE audit

The starting worktree was clean on local `main` at `d172607`, with no configured remote. The work used Ubuntu 24.04.3 LTS under WSL2 x86_64, Python 3.12.3, pip 24.0 and Git 2.43.0. The pinned dependencies were reused, including Pydantic 2.14.4 and RDFLib 7.6.0.

The offline baseline reproduced **322 tests in 5.40 seconds**, with zero failures or skips, and all 26 earlier controlled experiments. The audit confirmed that a v4 view could report a conclusion as supported after its justification links were removed. Runtime validation now requires resolved, linked and grounded proof graphs. A regression test reproduces the prior case. The v4 schema and examples are byte-identical. [SYNAPSE audit](004-synapse-audit.md)

## Implementation and ranking

PLASTICITY classifies typed semantic requirements using original source evidence, resolved participants, explicit known mappings and a review bound to the structured intent. Unknown terms can lead to review or reuse instead of further schema growth. Generated alternatives cover classes, anchored subclasses, typed object/datatype properties, constraints scoped to new declarations and qualified relationship entities. Generic search composes these operators and hashes normalized operation sets for deduplication.

The sandbox freezes an exact MNEMOSYNE cutoff, revalidates CORTEX integrity, creates experimental assertion records with original citations and runs unchanged rules against an isolated candidate pin. Comparing grounded proof graphs excludes configuration-only identity differences while preserving semantic rules and support structure. Supplemental candidate rules use a separately reported pin and receive no ranking credit. Gate failures and incomplete evaluations block growth. Ranking maximizes observation and development competency coverage, then prefers fewer definitions, operations and reinterpretations. NO_CHANGE wins when coverage cannot defensibly improve. [Architecture](../architecture/plasticity.md) · [Decision record](../decisions/0010-plasticity-constrained-search.md)

The library result selected `candidate:1912523909950f3f3b2d26b413ee144f1092f44da3092e627da2649125d7941c`. The garden and translated recommendations independently used their own namespace and base hash. Each joint recommendation composed two classes and four properties in six operations. For the qualified requirement alone, the provider generated both a four-operation representation and a seven-operation guarded alternative. Both represented the same observation and alternate development input, so the smaller proposal ranked first. Exact operation payloads and candidate pins are in the captured execution results. [Observed output](../../experiments/results/plasticity-004.json)

## Verification

The complete verification ran offline inside a network-isolated namespace.

| Command or check | Result |
| --- | --- |
| `python -m pytest -q -r s` | **359 passed in 9.09 seconds**, with zero failures and skips. |
| `python -m ruff check .` | All checks passed with Ruff 0.17.7. |
| `python -m ruff format --check .` | 125 files already formatted. |
| `python -m mypy` | No issues in 53 source files with mypy 1.20.2. |
| `python -m pip check` | No broken requirements found. |
| `python -m aion.schemas --check` | All 25 schemas regenerated identically. |
| Draft 2020-12 verification with jsonschema 4.10.3 | All 25 schemas and example instances validated. |
| Earlier milestone commands | Both GENESIS demos and C001–C006, M001–M009 and S001–S011 passed. |

All required PLASTICITY checks passed in the library, garden and translated vocabulary. A different Python hash seed reproduced the results after removing wall-clock timings. One intermediate execution reported a P003 harness mismatch in all three vocabularies because its expected record omitted the two planned independent-reference fields. The witness had already passed the reference and its missing-qualifier control had failed validation as intended. The final harness checks both fields and records all comparisons.

## P001–P014 observed outcomes

| ID | Outcome |
| --- | --- |
| P001 | Generated a class and a subclass from category and anchored distinction requirements. |
| P002 | Generated object and datatype properties from typed source requirements. |
| P003 | Represented all three roles and preserved provenance. An independently authored ontology accepted the translated witness and rejected its missing-qualifier control. |
| P004 | Reused the existing mapping and recommended NO_CHANGE for alias, typo and unreviewed-label controls. |
| P005 | Bad signatures, missing evidence, unresolved participants, inferred input and malformed wire data generated no extension. |
| P006 | Produced two viable qualified alternatives with four and seven operations. |
| P007 | Coverage rose from 1/10 to 4/10 observations and from 0/2 to 2/2 development competency cases in each vocabulary. |
| P008 | Preserved five admitted assertions, one invalid assertion control, five supported conclusions and one unsupported conclusion control. No old-rule conclusion appeared or disappeared, and normalized proofs matched. |
| P009 | Rejected a proposed cardinality weakening on an existing protected scope. |
| P010 | Preserved the trusted event bytes, ontology fingerprint, original pin and historical proofs. |
| P011 | Preferred the four-operation qualified candidate with equal coverage. |
| P012 | The engine composed the same roles across original and renamed vocabularies, including an entity-valued qualifier in the translated fixture. |
| P013 | **Deferred.** Sequential experimental branch transitions are optional in this brief and remain for HOMEOSTASIS. |
| P014 | Both bounded generation and mandatory reasoning limits produced incomplete results with NO_CHANGE. |

Across each reviewed synthetic suite, the gap-classification precision and recall were 3/3 and 3/3, and the false mutation recommendation rate was 0/7. These denominators measure deterministic separation with supplied reviews. Each joint search evaluated 17 extensions plus NO_CHANGE, and each selected proposal preserved provenance on 3/3 newly represented observations. Recorded joint evaluation times were 0.300434 seconds (library), 0.316275 seconds (garden), 0.301676 seconds (translated). The separate development reference and unseen competency inputs cannot participate in candidate generation. [Protocol and metrics](../../experiments/protocols/plasticity.md) · [Independent reference](../../domains/fixtures/plasticity/reference.ttl)

## Demonstration, integration and limits

`python -m aion plasticity-experiments` prints the frozen original state, source observation and gap, generated recommendation and operation diff, validation and proof checks, rejected protection probe, no-change controls and preserved trusted fingerprints. It exits 0 when all required checks match.

V5 adds four opt-in contracts for semantic requirements, gap assessments, candidate proposals and evaluated recommendations. V1–V4 schemas and examples stay byte-identical. The integration guide covers the ontology, ingestion, graph, context, applied agent and independent evaluation workstreams. [Validated integration examples](../contracts/plasticity-adapter.md) · [Team handoff](../../TEAM_INTEGRATION.md)

PLASTICITY handles structured reviewed observations in a finite semantic fragment. Natural-language discovery, factual entailment, model training, trusted approval and activation, rollback and production deployment are outside this milestone. Candidate and authority state remain process-local. Reported improvements concern controlled synthetic representation, with no claim about held-out generalization or downstream model performance.

HOMEOSTASIS should define separate authority for approving and promoting an exact candidate fingerprint, with reproducible developmental and held-out regression gates, auditable branch transitions, and rollback semantics tied to prior immutable ontology/rule pins. Preserve NO_CHANGE and make any sequential experimental lineage distinct from production activation.
