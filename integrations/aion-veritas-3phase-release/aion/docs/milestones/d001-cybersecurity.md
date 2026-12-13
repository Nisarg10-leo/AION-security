# AION D001 · Cybersecurity domain foundation

D001 delivers a defensive vertical slice for vulnerability applicability and potential repository exposure. It starts with typed, attributed PyPI advisory and dependency evidence, evaluates exact releases, derives supported conclusions, and replays corrections and withdrawals through the existing knowledge log. It also exercises two genuine domain representation gaps through the released PLASTICITY evaluator. All scenarios use labelled synthetic data.

## Repository and verification

The development branch is `domain/cybersecurity-d001`, based directly on the completed PLASTICITY commit `9cc5e91`. Before editing, an offline run reproduced **359 passing tests in 9.76 seconds**, with zero failures or skips, all 25 schemas, and all five milestone demos. The v4 proof-validation audit was already present in that baseline. D001 adds domain code and fixtures under the applied domain boundary. The base reusable Python implementation, published v1–v5 contracts, schema files, library/garden fixtures and historical result files are byte-identical to the baseline.

| Final command or comparison | Observed outcome |
| --- | --- |
| Offline `python -m pytest -q -r a` | **392 passed in 13.23 seconds**. Zero failures and zero skips. D001 adds 33 regressions. |
| `python -m ruff check .` | All checks passed. |
| `python -m ruff format --check .` | 144 files already formatted. |
| `python -m mypy` | Success across 64 source files. |
| `python -m pip check` | No broken requirements. |
| `python -m aion.schemas --check` | 25 published schemas verified, with 9 v1, 4 v2, 5 v3, 3 v4 and 4 v5. |
| Independent JSON Schema validation, `jsonschema` 4.10.3 | 179 D001 wire instances verified against published schemas, including 156 v1 nested records, 3 v2, 8 v3, 6 v4 and 6 v5 instances. |
| GENESIS demo, CORTEX, MNEMOSYNE, SYNAPSE and PLASTICITY | All ran offline to completion. GENESIS output matched the baseline byte for byte. Each of the four remaining demo reports matched both the pre-change capture and the published reference after omitting timing fields. All 39 PLASTICITY checks passed. |
| `python -m aion validate-adapter domains/cybersecurity` | `VALIDATED`. 36 entities, 110 claims with evidence dependencies, nine digest-verified evidence records and 753 passed rule checks. Zero diagnostics. |
| D001 v3 replay and `python -m aion.domains.cybersecurity` | Authorized event log reproduced exactly and the historical cutoff reproduced its proof view. **16/16 experiments passed**. |

The verified runtime used Python 3.12.3, Pydantic 2.14.4, RDFLib 7.6.0 and packaging 26.4. The [observed result](../../domains/cybersecurity/results/d001-experiments.json) includes fixture SHA-256 digests. The [raw CORTEX decision](../../domains/cybersecurity/results/d001-conformance.json) contains the per-record evidence checks and rule trace. Its ontology fingerprint is `7bcea125fd4876c4c41451571fc782dd98b685810a18cb89295233e3da83e0db`. The combined Turtle digest is `03012481e3be635f3b12f712357a336e06c6b4750f08bc42e27ee99361d3e8e2`.

## Ontology and rules

The local namespace is `https://aion.example/cybersecurity/` at ontology version `v1`. CORTEX compiled **23 classes, 28 object properties, 14 datatype properties, 22 subclass declarations, four disjoint pairs and 29 cardinality paths**. D001 uses named classes/properties, named subclass and disjoint pairs, RDFS property signatures and SHACL `targetClass`, direct `path`, `minCount` and `maxCount`. The domain gate verifies package/version identity, advisory status and revision ownership, range events and source provenance, snapshot-coherent dependency paths and explicit technique associations. CORTEX's semantic fragment enforces class/domain/range and datatype restrictions separately from SHACL cardinality. [Compiled definitions and generated diagram](../../domains/cybersecurity/README.md) · [Predicate dictionary](../../domains/cybersecurity/mappings/PREDICATES.md)

The [standards mapping](../../domains/cybersecurity/mappings/STANDARDS.md) records primary-source versions, sections, retrieval date and scope for OSV 1.9.3, STIX 2.1, ATT&CK 20.1, CWE 5.0, PROV-O, SHACL, ECMA-427/PURL and Python Packaging. CVE lifecycle and GitHub Global Advisory definitions supplement the identity policy. Shared vulnerability IDs retain independent advisory and evidence lineage. For PyPI public PEP 440 releases, the evaluator implements inclusive introduction, exclusive fixed, inclusive last affected, exclusive upper limits, the special `0` introduction, multiple intervals and explicit lists. It returns `MATCH`, `NO_MATCH`, `UNKNOWN`, `INVALID_RANGE` or `UNSUPPORTED_RANGE` with reasons. Same-name npm and PyPI remain separate. [Domain identity, time and applicability policies](../../domains/cybersecurity/policies/DOMAIN_POLICY.md)

| Policy | Executable behavior |
| --- | --- |
| R01 | Derives a vulnerability-to-version fact from the eligible advisory revision, its bound affected range, exact package and release, and a deterministically checked, attributed `rangeMatchesVersion` premise. |
| R02 | Derives potential exposure from an observed top-level dependency occurrence resolved to an affected version. |
| R03 | The seed and step rules traverse an explicitly supported multi-edge occurrence path within one repository and inventory source snapshot. The exposure rule uses the resolved terminal occurrence and R01. |
| R04 | Records an explicit source-attributed weakness classification as an asserted fact. |
| R05 | Records explicit attribution and context on the typed vulnerability-to-technique association. Source evidence and compatible roles are required. |

The [v4 program](../../domains/cybersecurity/rules/d001.json) contains five approved positive rules including the three R03 clauses. The example direct proof has qualification `policy_qualified`, three derivations and thirteen evidence-backed base assertions. [Proof JSON](../../domains/cybersecurity/results/d001-example-proof.json)

## Observed D001 experiments

| Experiment | Actual result |
| --- | --- |
| E01 · Ontology conformance | CORTEX loaded 23 classes, 42 predicates and 29 cardinality paths. |
| E02 · Constraint enforcement | Accepted the valid batch. Detected the wrong object type, missing ecosystem, bad evidence bytes and invalid contract. Rejected the fabricated computational premise and technique association without observed evidence. |
| E03 · Identity | Same-name PyPI/npm stayed distinct. PyPI spellings normalized consistently. Reviewed aliases joined an explicit vulnerability ID group while unreviewed IDs stayed separate. |
| E04 · Applicability | All 17 checks matched, including introduced/fixed/last-affected boundaries, prereleases, exclusive limits, multiple intervals, explicit union, absent/invalid versions, malformed ranges, Git and ecosystem mismatch. |
| E05 · Dependency reasoning | The direct and multi-edge transitive repos were both supported as potential exposures. The unrelated repo had no derivation. Both R03 path clauses executed. |
| E06 · Provenance | The explanation reached R01, with computed matches attributed to both independent advisory sources. The separate primary weakness disagreement retained both attributed reports. |
| E07 · Correction | A2 narrowed the range, leaving the current transitive conclusion unsupported. The earlier cutoff still reproduced the original supported conclusion, and both eligible sources supported the direct case at cutoff 2. |
| E08 · Retained support | With A2 withdrawn, the direct conclusion remained supported solely by B1. |
| E09 · Final withdrawal | With B1 withdrawn, the maintained direct conclusion became unsupported and its proofs were invalidated. Authorized replay reproduced the event bytes and the historical proof. |
| E10 · Base representation | Both evidence-backed qualified observations were reviewed as supported gaps. The base ontology retained the existing remediation relation while lacking a typed association between the qualifier and the applicability/remediation assertion. |
| E11 · Negative controls | Alias and existing term were `NO_GAP`. Typo and incompatible role were `MAPPING_ERROR`. Missing evidence and unresolved participant were `MISSING_INFORMATION`. Other cases were identified as ambiguous, unsupported or merely suspected. |
| E12 · Adapter conformance | CORTEX returned `VALIDATED` with no diagnostics. Archived technique revisions retained distinct `REVOKED`, `DEPRECATED` and `ACTIVE` states. |
| E13 · Adaptation | The released generator produced two scored candidates per case. Each selected four-operation candidate kept all three roles and passed its alternate development question and the existing remediation check. |
| E14 · Restraint | The combined controls produced `NO_CHANGE` and zero mutation candidates. |
| E15 · Independence | The existing CORTEX, MNEMOSYNE, SYNAPSE and PLASTICITY structural outputs matched. PLASTICITY's translated neutral fixture matched as well. |
| E16 · Evolution interaction | Each selected candidate preserved all six existing conclusions and their proof graph, one typed rejection and one expected absent conclusion. No lost or additional conclusion. No supplemental rules supplied. Both reports recorded unchanged trusted state. |

## Development questions and adaptation metrics

The [21 development questions](../../domains/cybersecurity/competency/questions.json) link expected outcomes to implemented vocabulary and related experiments. Each request uses verified synthetic evidence, three typed role values and an explicit semantic review. The applicability case distinguishes the release qualified by a setting. The remediation case distinguishes the deployment setting qualifying a recommendation. The base already models `ConfigurationSetting`, an affected-release result and a generic remediation relation. A binary relation keeps only the endpoints, and a standalone setting assertion leaves its association ambiguous. There was no adequate declared qualified representation. PLASTICITY's deterministic provider generated operations from the gap and typed roles, with no supplied target mutation. Separate example observations used different target or qualifier values. Both ranked winners added one class and three properties in four operations. Guarded alternatives had equal coverage in seven operations. [Applicability report](../../domains/cybersecurity/results/d001-evolution-qualified-a.json) · [Remediation report](../../domains/cybersecurity/results/d001-evolution-qualified-b.json) · [Restraint report](../../domains/cybersecurity/results/d001-evolution-restraint.json)

| Metric | Numerator / denominator observed | Included | Excluded | Expected |
| --- | --- | --- | --- | --- |
| D001 qualified training observations, base to candidate | 0/2 → 2/2 | Both reviewed legitimate requirements | Existing facts, controls and all separate development questions | 0/2 → 2/2 |
| D001 distinct development questions, base to candidate | 0/2 → 2/2 | One distinct question per qualified intent | Repeated existing-remediation baseline, controls and independent final cases | 0/2 → 2/2 |
| D001 retained existing control observations | 2/2 | Reviewed synonym and named existing relation | New requirements and ordinary unsuitable cases | 2/2 |
| D001 false expansion controls | 0/7 | Typo, missing evidence, unresolved package, malformed role, ambiguity, derived report and unreviewed label | Adequate existing relations and legitimate gaps | 0/7 |
| Original PLASTICITY aggregate, per vocabulary | 1/10 → 4/10 | Three reviewed gaps, one adequate synonym, six unresolved/control cases below | Separate development competency questions and independent holdout | Retain the adequate synonym and cover all three reviewed gaps |
| Original PLASTICITY reviewed gap coverage | 0/3 → 3/3 | Category, binary relation and qualified relation | All seven control/adequate observations | 0/3 → 3/3 |
| Original PLASTICITY development questions | 0/2 → 2/2 | Two separate development questions | Training observations and independent holdout | 0/2 → 2/2 |
| Original PLASTICITY false mutation rate | 0/7 | All seven control/adequate observations | The three reviewed gaps | 0/7 |

The six observations outside original PLASTICITY's final coverage were a misspelled predicate, a wrong typed mapping, missing evidence, an unresolved participant, a derived source assertion, and an unreviewed changed label. The first five are deliberately unsuitable for automatic new representation. The sixth remains a suspected gap without enough review to establish a legitimate new semantic requirement. The historical outputs therefore show three covered reviewed gaps. They establish no count of legitimate unresolved requirements among the six. Historical outputs were preserved. [PLASTICITY protocol](../../experiments/protocols/plasticity.md) · [Original observed results](../../experiments/results/plasticity-004.json)

## Delivered interfaces and integration

- `domains/cybersecurity/` supplies modular Turtle, shapes, compiled adapter, rules, synthetic v1–v5 examples, development questions, generated DOT/SVG, source policies, standards mapping and full observed outputs.
- `src/aion/domains/cybersecurity/` supplies normalization, applicability, domain gates, a guarded proof/maintenance wrapper, synthetic lifecycle, PLASTICITY integration and demonstration. `tests/cybersecurity/test_d001.py` covers domain integrity and principal negative cases. `pyproject.toml` adds the optional cybersecurity dependency extra using the version already present in the repository lock.
- Persons 2–6 each have a specified required handoff artifact. Person 2 supplies frozen data and normalized evidence. Person 3 supplies graph projection and parity results. Person 4 supplies scoped intent and identifier resolution. Person 5 supplies typed read operations and reasoning transcripts. Person 6 controls the independent benchmark and answer key. [Team handoff and commands](../../domains/cybersecurity/HANDOFF.md)

The exercised v1–v5 interfaces had no compatibility blockers. The released scope is synthetic, bounded, point-in-time reasoning over public PyPI versions and explicit evidence. npm identity is supported with opaque version tokens. Git/SemVer range semantics, other package ecosystems, private registries, authenticity and corpus completeness remain open integration work. Potential exposure measures an observed dependency path and positive applicability within the stated evidence scope. Runtime exploitability, independent benchmarking, live source ingestion, Neo4j projection implementation and production agent behavior are outside the D001 evidence. Qualified candidate ontologies remain isolated and inactive.
