# PLASTICITY integration

V5 is opt-in. The v1–v4 records, manifests and proof contracts retain their wire format. This milestone adds four versioned schemas and independently validated example records.

| Contract | Use |
| --- | --- |
| `AdaptationRequest` | Source-attributed development observations, separate development competency observations, assertion negative controls and unsupported reasoning controls. [Example](examples-v5/AdaptationRequest.json) |
| `GapAssessment` | Pinned diagnostic including the source requirement, alternatives, impacted participants and available declared mappings. [Example](examples-v5/GapAssessment.json) |
| `CandidateSet` | Bounded provider proposal interchange, including explicit generated classes, predicates and candidate mappings. [Example](examples-v5/CandidateSet.json) |
| `AdaptationReport` | Experimental recommendation, base and candidate pins, candidate diffs, validation and regression outcomes, and original-to-candidate record mappings. [Example](examples-v5/AdaptationReport.json) |

The ontology team supplies the normal CORTEX ontology and catalog mappings. Ingestion supplies structured observations with citations to observed evidence already recorded at the requested cutoff. Use a distinct opaque semantic key to describe what the source needs to express, an optional existing parent or typed participant, and the original term and validity. Trusted composition supplies the reviewed requirement digests independently from the source. It can also supply a bounded provider via `ProposalProvider.propose(context) -> bytes`.

Call `evaluate(store, query, registry, pin, request_bytes, policy=policy)`. The query selects an explicit ontology version; the implementation freezes its visible transaction sequence before generating candidates. The return value holds experimental mappings and copied records with candidate IDs. A consumer must retain those scope labels, the original evidence IDs and the original failed representation. Candidate assertion IDs are experimental projection identities, with no committed admission event. The trusted log and original ontology/rule pin remain the reference.

A defensive adapter could describe a configuration-dependent applicability observation as a subject/object/qualifier requirement with existing typed participants. Domain experts own its semantics and evidence review. The core consumes the structured requirement and does not parse advisory prose.

Use `python -m aion plasticity-experiments` to reproduce the fixtures and controls. Final held-out tasks remain with the independent evaluation lead. [V5 schema directory](../../schemas/v5)
