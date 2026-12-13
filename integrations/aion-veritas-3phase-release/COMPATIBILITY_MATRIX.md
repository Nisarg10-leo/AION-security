# Compatibility matrix

| Boundary | Integration decision | Coverage boundary |
| --- | --- | --- |
| P1 runtime | Use the one frozen source tree and locked wheel set. Reuse its current Command Center request and response models. | Existing rule, schema and ontology pins are retained. |
| P2 to P1 | Validate and replay a separate source-grounded bundle with the frozen validators and temporal store. Expose a provenance summary. | Its state and event identifiers stay separate from D004-A, NEXUS and SENTINEL. Full normalized datasets are absent. |
| P3 to P1 | Reuse original typed loaders and bounded read APIs. Add a disjoint label for the accepted SENTINEL projection with verified scope, snapshot and output IDs. | Neo4j is a read projection. Local refresh accepts pinned inputs only. |
| P4 to P5 | Keep the resolver and adapter interfaces. Map supported upstream requests into the pinned dashboard runtime. Bind the D004-A registry to the selected dashboard scenario, world time and maximum accepted sequence. | SENTINEL-only actions use structured controls. Resolution ambiguity, conflicts and unsupported intents abstain before dispatch. |
| P5 to P1 | Reuse P5 dispatch and accepted replay controller for D004-A. Its dispatch port can forward a typed SENTINEL wire envelope to the frozen runner. | One local HTTP transport wraps existing operations. Core owns all verdicts and evidence. |
