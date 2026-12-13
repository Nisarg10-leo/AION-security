# CORTEX architecture

CORTEX binds ingestion to a registered ontology snapshot and separates schema, integrity and provenance decisions from epistemic status. It operates on the same library and garden vocabularies used in GENESIS, with additional subclass, disjointness and shape declarations.

| Component | Entry point | Behavior |
| --- | --- | --- |
| Portable loader | `aion.cortex.ontology.load_ontology` | Parses bounded local Turtle bytes, verifies the manifest's raw-byte digest and checks the supported RDF and SHACL profile. |
| Ontology catalog | `OntologyRegistry.register` and `resolve` | Trusted composition registers immutable definitions. Version selection is explicit. |
| Batch assessment | `CortexPipeline.validate` | Evaluates untrusted JSON against a registered version and a consistent corpus, then returns a reproducible decision. |
| Batch ingest | `CortexPipeline.ingest` | Performs the same assessment and commits all validated records under a lock. Requires the opaque write capability supplied by composition. |
| Candidate assessment | `CortexPipeline.assess_candidate` | Checks a new snapshot's protected definitions and compatibility with committed records. Requires the write capability. GENESIS retains its original digest-bound proposal grant. |
| Read view | `CortexPipeline.snapshot` | Returns detached data, including copies of mutable metadata. |
| Adapter conformance | `python -m aion validate-adapter` | Builds an isolated catalog and runs the read-only validation path. |

Trusted Python application code constructs the catalog and an opaque object token. Untrusted files provide source content and declarations. A future service must authenticate callers, keep the token out of request data, and enforce domain authorization. The process assumes trusted code inside Python. The legacy memory adapter exposes read views publicly and keeps its raw writer private. The v1 `KnowledgePipeline` constructor still accepts the configured adapter or a trusted `KnowledgeWriter`.

## Batch semantics

An ingestion call is bound to one domain and version. It validates the v2 envelope and nested v1 records, checks identity and source revisions, resolves evidence and entities, checks predicate signatures, and executes completeness and cardinality constraints. Evidence, entities and claims in the batch can resolve one another independent of record order. References from another domain or version are outside this view.

- **VALIDATED** means all applicable checks passed. Exact canonical replay preserves prior records.
- **QUARANTINED** means an incomplete reference, unsupported assertion, missing required value or unresolved mapping needs review. The decision is returned to the caller.
- **REJECTED** means a hard contract, integrity, identity, authorization or constraint error occurred. Hard errors take precedence over reviewable findings.

A quarantined or rejected batch leaves committed data untouched. An accepted batch swaps the staged state under one lock. Source assertions keep their original epistemic statuses. Decisions include rule traces, ontology fingerprints, evidence verification levels and per-claim dependencies. The pipeline generates no event ID or clock timestamp. Recording timestamps come from v1 records.

## Resource and service boundaries

JSON inputs are limited to 512 KiB, Turtle to 256 KiB and 6,000 parsed triples. A batch holds at most 256 records, each claim reference list 64 IDs, and each additional entity class list 32 IDs. The catalog caps snapshots at 256. Each ontology limits class and predicate declarations to 256 in total and its hierarchy, disjointness and shape collections to 256 each. The corpus is limited to 4,096 records and 8 MiB of canonical record bytes. Diagnostics are capped at 128 with a truncation flag. Later errors still affect the outcome.

The Linux adapter reads three fixed filenames and rejects symlinks and special files. Turtle parsing has byte and graph limits but no separate OS sandbox or CPU timeout. The validator performs no remote lookup and does not execute document text or query expressions. Production service admission, directory ownership, durability and cross-platform filesystem behavior lie outside this reference implementation.

[Semantic fragment](cortex-fragment.md) · [Registry](cortex-registry.md) · [Evidence and provenance](../contracts/cortex-provenance.md) · [Diagnostics](../contracts/cortex-diagnostics.md)
