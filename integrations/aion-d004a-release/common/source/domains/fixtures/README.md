# Synthetic ontologies

The library and garden fixtures are entirely invented. Their `example.test` IRIs are vocabulary identifiers. Each directory contains a Turtle definition, a digest-bound adapter manifest, and a scenario with entities, evidence, claims, an invalid assertion, a representation gap and an additive proposal. The reference store and authorization grants created by the demo exist only for the duration of the run.

## CORTEX adapters

The library and garden directories each contain a `cortex/` adapter with a v2 manifest, profile extensions for hierarchy, disjointness and cardinality, and an evidence-backed v2 batch using the same vocabulary. The `malformed/` bundle declares a valid ontology and intentionally submits incompatible records. Run `python -m aion validate-adapter` with any of these adapter directories.

## PLASTICITY reference

The separate `plasticity/reference.ttl` fixture defines a neutral qualified-occurrence representation with explicit role cardinalities. The experiment checks emitted witness bindings against it after generation. The generator receives the original domain ontology and reviewed structured observations only.
