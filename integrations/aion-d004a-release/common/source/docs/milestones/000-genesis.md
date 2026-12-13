# Milestone 000 completion report

## 1. Environment and repository

The starting workspace contained empty `outputs/` and `work/` directories and no Git repository or team files. GENESIS initialized a local `main` repository in `outputs/aion` and recorded the deliverables in an initial commit. The repository has no remote configured.

Verification ran on Ubuntu 24.04.3 LTS under WSL2, Linux x86_64, with Python 3.12.3, pip 24.0 and Git 2.43.0. The host exposed `python3` and pytest 7.4.4. Project dependencies were installed into isolated virtual environments. The final verification used a fresh environment and local wheels inside a network-isolated Linux namespace. [Verified dependency lock](../../requirements-genesis.lock)

## 2. Files created

| Location | Contents |
| --- | --- |
| Repository root | README, AGENTS.md, team integration handoff, project config, dependency lock, Git ignores and empty environment template. |
| `src/aion/` | Typed contracts, closed-profile Turtle parsing, SHACL projection, storage ports, development adapter, ingestion and semantic validation, candidate governance, schema generator and demo. |
| `schemas/v1/`, `docs/contracts/` | Nine versioned JSON Schemas, nine example JSON records and the wire contract rules. |
| `domains/fixtures/` | Synthetic library and garden ontologies, manifests and scenarios. |
| `tests/` | Unit and integration coverage for positive and negative paths. |
| `docs/`, `experiments/protocols/` | Architecture, decision records, research specification, planned run prerequisites and this report. |

## 3. Architecture decisions

- Use Turtle for formal definitions and an explicit OWL/RDFS profile for deterministic domain and range validation. Generate SHACL Core shapes for the supported predicates. [ADR 0001](../decisions/0001-formal-profile.md)
- Address claims and evidence independently, preserve attribution and time, and compare canonical payloads on retries. Use an append-only memory adapter behind the storage interface for this milestone. [ADR 0002](../decisions/0002-immutable-claims.md)
- Bind authorization to a principal and exact proposal digest, build a separate candidate, check the existing read snapshot, and audit the decision. [ADR 0003](../decisions/0003-candidate-governance.md)

## 4. Implemented functionality

The pipeline loads a manifest-verified ontology, validates source evidence and entities, and ingests structurally valid reported or hypothetical claims. It enforces identifiers, explicit predicate domains/ranges, reference existence and time forms. Replays preserve immutable records and ordered evidence IDs. Independently attributed reports remain separate, including conflicting ones. The result distinguishes an undeclared class or predicate from an invalid use of a declared concept or a missing record.

Governance validates authorized additive proposals against the named base, supporting evidence, protected declarations and a consistent snapshot of existing records. Successful calls return an isolated immutable candidate. Rejected and successful decisions include audit reasons. The candidate path preserves the active ontology and knowledge store.

## 5. Verification

The following commands ran after installing the pinned wheels and editable package in a fresh network namespace with package indexes disabled.

| Command | Observed result |
| --- | --- |
| `python -m pip check` | No broken requirements found. |
| `python -m pytest -q -r s` | **117 passed in 0.35s**, with 0 failures and 0 skips. |
| `python -m ruff check .` | All checks passed with Ruff 0.17.7. |
| `python -m ruff format --check .` | 33 files already formatted. |
| `python -m mypy` | No issues in 17 source files with mypy 1.20.2. |
| `python -m aion.schemas --check` | All 9 committed schemas match their generating models. |

The runtime dependencies were Pydantic 2.14.4 and RDFLib 7.6.0, and the suite used pytest 8.4.2. A separate offline check with the host's jsonschema 4.10.3 verified the draft 2020-12 metaschema and example validation for all nine schema/example pairs. jsonschema is a supplemental verification tool here. It is outside the project's runtime and test lock.

## 6. Demonstration

Run `python -m aion.demo` from the repository root with the documented environment active. The command exited successfully and printed one JSON record per synthetic domain. [Setup commands](../../README.md#run-locally)

| Domain | Stored claims | Invalid assertion | Gap code | Unauthorized trial | Authorized check and candidate trial | Active after candidate |
| --- | ---: | --- | --- | --- | --- | --- |
| Library | 3 | `wrong_object_type` | `unknown_predicate` | `unauthorized_mutation` | Both `valid` | `representation_gap`, active state unchanged |
| Garden | 3 | `wrong_object_type` | `unknown_predicate` | `unauthorized_mutation` | Both `valid` | `representation_gap`, active state unchanged |

Each record also printed the three exact evidence lists in stored claim order. In both domains the first claim retained two evidence IDs, and the next two retained one each. The audit outcomes in both domains were `["invalid", "valid"]`.

## 7. Team integration

The handoff defines typed inputs and outputs for ontology research, normalization, Neo4j, context resolution, applied agents and independent evaluation. Production storage and domain query teams can use the fixed knowledge ports and the proposed mapping of claims, evidence and ontology identifiers. [Team integration](../../TEAM_INTEGRATION.md) · [Neo4j mapping](../architecture/genesis.md#neo4j-adapter-plan)

## 8. Security and dependency limits

Proposal status and source text are untrusted. Candidate authorization depends on an externally authenticated principal and a trusted digest grant. No query execution or model integration is present. The formal loader reads local Turtle bytes and rejects imports and triples outside its declared profile. The process-local store and audit sink suit fixture runs. Durable audit, authenticated service boundaries and app-level admission limits are production work. SHACL generation is covered by tests; pySHACL is outside the verified dependency set. The pinned installation is verified on Linux x86_64 with Python 3.12.3.

## 9. Deferred capabilities

Durable bitemporal reconstruction, state transitions, truth maintenance, source acquisition, production persistence, context compilation, ontology activation, rollback and automatic proposal generation are deferred. GENESIS has no agent integration, experimental baseline execution, held-out scores, or evidence about either research hypothesis. [Research protocol](../research/protocol.md)

## 10. Recommended Milestone 001 scope

Agree with the ontology and Neo4j owners on the portable profile and lossless mapping. Build adapter conformance checks that exercise stable IDs, provenance, validation parity, and snapshot consistency. Design the persisted revision and authorization model with the storage owner before adding activation or historical queries. Establish versioned development competency fixtures with independent evaluation while keeping the held-out key sealed.
