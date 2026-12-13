# CORTEX diagnostic catalogue

A diagnostic identifies its machine code, record kind and ID when available, ontology version when resolvable, available evidence IDs, concept IRI, input path, message, severity, handling and extension consideration flag. The batch decision also records rule results and unevaluated reasons.

| Brief | Code | Interpretation and handling |
| --- | --- | --- |
| G01 | `unknown_entity_type` | Class unresolved in this version. Review source mapping. |
| G02 | `unknown_predicate` | Predicate unresolved in this version. Check spelling, mapping and current vocabulary. |
| G03 | `invalid_domain_range` | Known term used in the wrong role, domain, object class or datatype. Correct the assertion or mapping. |
| G04 | `missing_required_property` | Too few distinct reported values. Supply evidence-backed input. |
| G05 | `unresolved_entity` | Referenced entity is absent or has unresolved or inconsistent types. Resolve its reference. |
| G06 | `unresolved_evidence`, `unsupported_evidence`, `digest_mismatch` | Supply missing evidence, source-aligned observations or content matching its digest. |
| G07 | `ambiguous_mapping` | Configured mapping has multiple registered concepts of the requested role. Resolve the mapping explicitly. |
| G08 | `suspected_representation_gap` | Reviewed signature remains unrepresented with source-aligned, integrity-verified observed evidence. Consider an extension after domain review. |
| G09 | `protected_constraint` | A candidate changes a protected definition or associated constraint. Preserve the protected base. |
| G10 | `unsupported_construct` | The ontology uses a construct outside the local profile. Provide supported declarations or request a profile review. |

Other codes cover authorization, identity, revision digest collisions, malformed contracts or files, namespace or version mismatch, epistemic status, invalid ontology, disjointness, cardinality overflow, missing claim links and resource limits.

G08 requires a configured `GapReview` from trusted composition. It matches a specific unknown predicate, resolved domain and range, and verified evidence ID. Known alternatives, unresolved references, failed provenance and invalid predicate use preclude that classification. One known alternative leaves a mapping-review case with no rewrite. Multiple registered alternatives yield ambiguity. G08 is a suspected gap under the supplied fixture policy. The classifier performs no autonomous semantic discovery or entailment.
