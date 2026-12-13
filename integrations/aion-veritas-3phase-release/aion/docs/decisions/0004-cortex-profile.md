# ADR 0004 · Checked portable profile and immutable registry

Status accepted for CORTEX.

Use a bounded RDF/OWL/RDFS fragment with named inheritance, disjointness and a SHACL cardinality subset. Predicate use is checked against explicit types and their inheritance closure. Fingerprint normalized declarations and constraints to exclude triple order and blank-node labels. Keep a separate raw Turtle digest for bundle integrity.

Resolve definitions by domain and version and preserve protected semantics across snapshots. Assess candidate definitions against the committed corpus while retaining the base version selection. Preserve v1 consumers.
