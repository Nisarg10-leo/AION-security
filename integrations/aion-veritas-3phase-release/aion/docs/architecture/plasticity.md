# PLASTICITY architecture

PLASTICITY takes structured observations and generates additive ontology proposals. It freezes a MNEMOSYNE transaction prefix and valid-time query, verifies a SYNAPSE rule pin, and uses CORTEX for schema and assertion checks. Candidate ontologies, assertion records and revalidated rule pins live in a local evaluation scope. The experimental results can be inspected before any separate governance decision.

## Gap assessment

A v5 observation states a semantic requirement with original source identity, snapshot, evidence IDs, extracted statement, validity and recording time. Its requirement can express a new category, an ordinary subject/object relationship, a relationship with an explicit extra qualifier, or a known missing source field. Categories may specify a required existing parent to express a distinction within an existing class. An observation carries an opaque semantic key and may retain the original term. It contains no target ontology operation or generated identifier. Original source text and labels are inert.

Gap assessments bind the exact typed observation to the ontology version/fingerprint, frozen knowledge fingerprint, affected participants/predicate, candidate mappings, failed requirements, related development competency IDs and recommended next action. The classifier distinguishes these dispositions.

| State | Reason and action |
| --- | --- |
| `NO_GAP` | A declared term or reviewed catalog equivalent has a compatible typed representation. Reuse it. |
| `MAPPING_ERROR` | An explicit typo, category anchor or signature is incompatible. Repair mapping before revisiting schema. |
| `MISSING_INFORMATION` | Participants, required source fields or source evidence are missing at the cutoff, or aligned bytes cannot be verified. |
| `AMBIGUOUS` | More than one declared mapping fits, or interpreting an existing entity would require changing its type. |
| `UNSUPPORTED_ASSERTION` | The record is outside the reported-source profile, or citation kind, source alignment or digest checks failed. |
| `SUSPECTED_SCHEMA_GAP` | Verified evidence and resolved participants leave an unrepresented requirement with no reviewed semantic intent. Request review. |
| `SUPPORTED_SCHEMA_GAP` | The separately reviewed key and requirement match the structured intent, evidence checks pass and no adequate representation exists in the declared catalog and fragment. Generate candidates. |

The catalog is trusted input distinct from source records. It can declare aliases, existing narrower types with ancestry checks, predicate mappings and three-role composite mappings. A spelling resemblance or absent identifier alone proves neither equivalence nor a gap. Raw malformed records fail input parsing before provider execution. Gaps describe requirements relative to the profile, and integrity-verified bytes remain distinct from source authenticity or entailment.

## Bounded generator and mutation operators

The deterministic provider groups supported observations by semantic key. It derives compatible signatures from the actual participant types and the CORTEX hierarchy. Each group can contribute a minimal extension, a broader typed subject signature where an ancestor exists, or a guarded representation. The algorithm enumerates bounded combinations across groups, including the empty proposal. Operation order is normalized by sorted canonical bytes. Candidate identity hashes the base fingerprint and normalized additive operations. Duplicate operation sets are grouped, and conflicting interpretations for a semantic key fail the sandbox. The provider receives observations and assessment data, without development question inputs or held-out data.

| Operator | Description |
| --- | --- |
| O1 | Add a class for a category without an anchor. |
| O2 | Add a fresh subclass of an explicitly required existing parent. |
| O3 | Add an object property with declared domain and range. |
| O4 | Add a supported datatype property for a typed literal. |
| O5 | Add cardinality bounds scoped to both a newly introduced class and newly introduced property. Existing scopes retain their constraints. |
| O6 | Compose a fresh relationship class with separate subject, object and qualifier role properties. The optional guarded variant makes each role exactly one. |

IRIs are minted from the ontology namespace and a SHA-256 digest of opaque semantic keys, roles and typed signatures. CORTEX validates the complete declaration set and reservations. Validation rejects additions that reuse identifiers and any changed or removed existing definition. Composition operates across independently typed requirements; relationship participants must already resolve in the frozen prefix. Search defaults are 32 candidates, 24 operations per candidate and depth 2. Depth distinguishes direct operators from composite qualified roles. Search truncation explicitly prevents recommending an extension.

An optional provider can return v5 proposal bytes to the same parser and sandbox. This interface accepts structured output. The local deterministic provider is the implemented generator.

## Sandbox, provenance and reasoning regression

The evaluation fixes the selected knowledge sequence, including timestamp ties, before observing candidate data. It copies archived claims to resolve historical links as well as eligible point-in-time assertions, and checks independently resolved evidence only from that prefix. A sandbox reinterprets a qualifying source record as an entity or one or more claims with deterministic experimental IDs. It retains the original failed representation, ordered evidence references, source identity, extraction method, validity and recording fields. A qualified relationship creates exactly three asserted role records encoding the original participant and qualifier values. Candidate-only records never enter the trusted event log.

Each proposal replays existing corpus integrity through CORTEX and validates candidate rows through the same projection rules. Development positive controls include the frozen corpus, development negative assertions must fail for the expected reason, and selected previously unsupported conclusions must remain unsupported. The sandbox registers unchanged old rules under a candidate-specific ontology fingerprint. Comparison normalizes graph identities to ground facts, rule/version, bindings, premise relationships, base claim admission events, grounding and evidence references. It checks previously supported conclusions, new unexpected conclusions, and normalized proofs. It also reads the original snapshot and program again and compares the trusted event bytes. Candidate-specific supplemental rules, when explicitly provided, receive a second isolated pin and a separate result with no ranking credit.

The checks cover these explicit records and frozen contexts. They establish no unrestricted logical conservativity, factual truth or held-out performance. Missing or incomplete mandatory regression evidence blocks recommendation. The process-local security boundary assumes trusted Python composition and keeps approval or activation capabilities out of the proposal interface.

## Ranking

All hard-gate failures sort below eligible candidates. Eligible candidates sort lexicographically by coverage of development observations, coverage of development competency cases, then ascending new semantic definitions, operation count and reinterpretation count. Candidate ID serves as the deterministic final tie-breaker. NO_CHANGE is always available. A candidate must strictly improve coverage over NO_CHANGE. Invalid candidates, resource failures, unresolved observations and redundant submissions remain visible in the report.

[Integration and examples](../contracts/plasticity-adapter.md) · [Experiment protocol and metrics](../../experiments/protocols/plasticity.md)
