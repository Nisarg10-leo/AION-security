# Supported semantic fragment

CORTEX reads a bounded UTF-8 Turtle graph with RDFLib.

| Construct | Effect |
| --- | --- |
| `owl:Ontology` and `owl:versionIRI` | Exactly one ontology and one version IRI in the declared namespace. |
| Named `owl:Class` | Explicit class declaration. |
| `rdfs:subClassOf` | Reflexive and transitive closure over an acyclic named multiple-inheritance graph. Applied to membership and shape targets. |
| `owl:disjointWith` | Symmetric named class pairs. Inherited contradictory classes invalidate a definition. Conflicting explicit memberships invalidate an entity. |
| `owl:ObjectProperty`, `owl:DatatypeProperty` | Each predicate has one explicit `rdfs:domain` and `rdfs:range`. Ranges are named classes or v1 XSD string, integer or boolean datatypes. |
| `sh:NodeShape`, `sh:targetClass`, `sh:property` | Named or blank-node shape with one target class and one or more distinct property shapes. |
| `sh:path`, `sh:minCount`, `sh:maxCount` | One predicate IRI path per property shape. Bounds are XSD integer values from 0 to 256 with at least one bound. Rules inherit down the hierarchy. A minimum of at least one expresses a required property. |

OWL domain and range axioms can imply memberships. CORTEX interprets those declarations as integrity rules over already resolved explicit types and their subclass closure. It does not infer memberships from predicate use. Its only semantic closure is named inheritance, and it executes its documented SHACL subset directly over staged records.

Counts use distinct canonical object terms for a subject and predicate across structurally valid reported assertions in the selected view. Independent reports of one object fill one slot, conflicting distinct objects fill separate slots, and hypothetical assertions fill none. Cardinality is a closed-world completeness check at batch assessment time. Missing required values ask for supporting input and never produce a negative assertion. Exceeding a maximum rejects the transaction. This view does not apply temporal overlap or reconstruction.

Imports, linked resources, class expressions, property chains, equivalence, inverse and transitive properties, OWL restrictions, blank class declarations, complex SHACL paths, custom severities, SPARQL constraints, arbitrary shape expressions and other triples outside the profile produce controlled errors. CORTEX provides no full OWL or general SHACL reasoning.
