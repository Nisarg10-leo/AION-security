# GENESIS architecture

The core accepts typed records against a named ontology version. Formal declarations describe which types and relationships can be represented. Structural validation checks that records fit this representation and that their referenced records exist. Epistemic status and source provenance carry the separate question of whether an assertion deserves trust.

## Component boundaries

| Component | GENESIS implementation or planned interface |
| --- | --- |
| Semantic kernel | `aion.contracts.ontology` models immutable declarations. `aion.semantic.turtle.load_turtle` loads the local formal profile and verifies manifest identity/version and digest when present. `aion.semantic.shapes.relationship_shapes` projects predicate constraints to SHACL Core. |
| Epistemic model | `ClaimRecord` carries six statuses, source attribution, evidence, optional premises and contradictions. `KnowledgePipeline` accepts reported and hypothetical records. |
| Temporal knowledge layer | Contracts represent valid and transaction time. Future bitemporal persistence supplies versioned snapshots and queries for both time axes. |
| Knowledge store | `KnowledgeReader.snapshot()` exposes `KnowledgeView` with entity, evidence and claim lookups and subject-based claim reads. `KnowledgeWriter` exposes atomic record inserts with equality-checked replay. `MemoryKnowledgeStore` is the development adapter. |
| Truth maintenance | Derivation and contradiction references resolve during claim validation. A future engine consumes governed state changes and exposes dependent conclusions, invalidation and retraction events. |
| Semantic evolution | `SemanticValidator` emits typed gap diagnostics; `OntologyMutation` carries proposals provided by callers. A future proposal generator consumes diagnostic and evidence IDs and emits unauthoritative proposals. |
| Governance | `CandidateValidator.validate` consumes a proposal and the principal from a trusted context, checks the digest through `MutationAuthorizer`, assesses the candidate against a consistent read view and writes the decision through `MutationAudit`. Activation and rollback belong to a future lifecycle. |
| Context compiler | Future input is `StructuredTask` and a read-side knowledge view. Its output will carry bounded, evidence-backed context and unresolved gaps for the applied agents. |
| Experimental runtime | Future baseline adapters consume versioned tasks and emit `ReasoningResult`, timing and cost records. Versioned run manifests will capture the prerequisites described in the research protocol. |

## Validation and candidate flow

1. Load UTF-8 Turtle from bytes. GENESIS accepts exactly one `owl:Ontology` with one `owl:versionIRI`, explicit `owl:Class` declarations, and `owl:ObjectProperty` or `owl:DatatypeProperty` declarations with one `rdfs:domain` and one `rdfs:range` each. RDF statements outside the profile fail the load.
2. Use the write-facing pipeline to validate and submit evidence, entities, then claims. Class membership uses the explicitly declared class of each entity. An otherwise valid record that needs an undeclared class or predicate yields `representation_gap`. Records with other errors are invalid, and a missing entity record yields a reference error. Validation collects both kinds of diagnostic on mixed claim failures.
3. Receive a proposal through the governance port. The authorization adapter checks the authenticated principal and the SHA-256 of the exact canonical proposal. The raw proposal starts pending. Governance checks the base version, affected concepts, protected identifiers, supporting evidence, the complete candidate vocabulary, and structural regressions on a read snapshot.
4. Return an immutable candidate only on success. The validator constructs new declarations without writing knowledge or changing the active version. The audit sink receives the principal, active version, proposal or malformed payload digest, structured decision and reasons before the decision is returned. The local sink stores entries in memory and loses them on process exit.

The profile uses direct domain and range checks on explicit types. It omits OWL reasoning, subclasses, imports, inverse properties, cardinality, blank-node declarations and equivalence. The generated SHACL graph covers known predicate subject and object types and literal datatype. Run it against a compatible RDF projection with explicit types and with entailment settings agreed by the adapter. The Python boundary owns closed-world vocabulary checks, ID uniqueness, evidence references, lexical forms, epistemic ingress and candidate governance.

## Neo4j adapter plan

- Represent entities as `:AionEntity` nodes with unique `entity_id` and the complete `type_id` IRI. Use an immutable unique full IRI for each ontology version. Keep RDF/OWL definitions versioned separately as semantic definitions.
- Represent each assertion as a `:AionClaim` node with unique `claim_id`, linked by fixed `:SUBJECT` and, for entity objects, `:OBJECT_ENTITY` relationships. Keep the complete predicate IRI as data. Store literal objects as datatype IRI and canonical lexical value. This preserves separately attributed reports that would collapse on a direct semantic edge.
- Represent evidence as `:AionEvidence` nodes with unique `evidence_id`. Use fixed claim-to-evidence relationships with an ordinal for ordered lists. Retain source ID, source record ID and snapshot ID or content SHA-256 on claims and evidence. Preserve premises, contradictions, statuses and both time axes. Use explicit unknown-validity state, including when the chosen graph representation omits null properties.
- Make writes transactional, use uniqueness constraints, and compare full canonical contents on replay. Implement the `KnowledgeView` snapshot consistency contract for candidate checks. Revisit storage design before adding transaction-time history so revisions of a stable claim ID can be retrieved without changing the logical identity.
- Build or bind parameterized, predefined queries with fixed property keys and labels. Keep read and write credentials and interfaces distinct. Apply AION validation before authorized writes. Neo4j holds the application data and does not automatically apply OWL semantics or SHACL constraints. Any graph projections or indexes derived from the authoritative store must remain rebuildable.

The supplied development store has one copy per stable record ID and no retention or history service. It snapshots the latest local record set under a lock. This snapshot is a consistent view for validation, with no user-facing as-of query.
