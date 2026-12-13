# ADR 0001 · Portable, checked ontology profile

Status accepted for GENESIS.

Use RDF/OWL/RDFS Turtle as the definition format, parsed locally by RDFLib. Support explicit classes, typed predicates, and exact domain/range checks. An explicit profile makes rejection and gap classification predictable across vocabularies. Out-of-profile statements fail closed so a team adapter can identify unsupported constraints during integration.

Generate SHACL Core shapes for the supported predicate type constraints. Keep claim identity, provenance, evidence and closed-world vocabulary checks at the application boundary. pySHACL remains a candidate for a later interoperability check. The GENESIS path exercises shape generation and executes its own deterministic relationship validation.

This profile leaves richer OWL semantics and ontology imports for a later design decision. The team can map validated instances to Neo4j through a separate adapter.
