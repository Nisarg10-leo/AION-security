# D001 integration handoff for Persons 2–6

Run from an AION checkout that contains the local D001 commit. Python 3.12 with the repository lock is the verified environment.

```bash
python -m pip install -r requirements-genesis.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m aion validate-adapter domains/cybersecurity
python -m aion.domains.cybersecurity --out /tmp/aion-d001
python -m aion temporal-query domains/cybersecurity/examples/EventLog.json domains/cybersecurity/examples/HistoricalQuery.json
```

The first command that uses `aion` checks the v2 CORTEX bundle. The D001 command runs the stricter domain gate and lifecycle, reasoning, competency and candidate experiments. Use the [ontology diagram](ontology.svg) and [predicate signatures](mappings/PREDICATES.md) as implemented vocabulary.

## Person 2 · Data engineering

Supply archived, licensed snapshots and normalized objects. The `synthetic` marker describes the released fixture bundle. For real source integration, use reviewed source identities and provenance rather than changing the existing fixture inputs.

| Envelope | Required data at D001 ingestion |
| --- | --- |
| V2 adapter manifest | `schema_version`, `domain_id`, `namespace`, v1 `provenance` (adapter ID/version, ontology ID/version/format/digest, synthetic flag), protected term IDs and required cardinalities. Exact files are `cortex-manifest.json`, `ontology.ttl`, `records.json`. |
| V2 ingestion batch | `schema_version="2.0"`, `ontology_version`, arrays of `entities`, `evidence`, `claims`. A batch accepts at most 256 total records and 512 KiB. |
| Entity wrapper | `record` with v1 `schema_version`, `entity_id`, declared `type_id` and optional label. Use `additional_types` only for compatible types. Supply the required `identifier` claim for every entity. |
| Evidence wrapper | `record` with v1 `schema_version`, `evidence_id`, `source_id`, `source_record_id`, `source_fingerprint` with observed `snapshot_id` and/or `content_sha256`. Supply UTF-8 `content` and SHA-256 where needed for applicability and PLASTICITY, `kind="observed"`, optional `locator`, `excerpt`, and optional wrapper metadata. Preserve origin IDs even when advisories share a vulnerability. |
| Claim wrapper | `record` with v1 `schema_version`, `claim_id`, `subject_id`, declared `predicate_id`, typed `object`, `source_id`, `source_record_id`, `source_fingerprint`, `evidence_ids`, `extraction_method`, `epistemic_status`, `valid_time`, `transaction_time.recorded_at`, `ontology_version`. Optional core derivation/contradiction lists have distinct semantics. Source inputs use `reported`; review operations can change status. |
| Object | `{"kind":"entity","entity_id":"…"}` or `{"kind":"literal","datatype":"http://www.w3.org/2001/XMLSchema#string","value":"…"}`. Booleans use `true`/`false` strings and integers use canonical base-ten strings with their datatype URI. |
| Temporal transaction | v3 `schema_version="3.0"`, `request_id`, `operations` (max 256). Use `ontology_registered`, `evidence_recorded` or `evidence_revised`, `entity_registered`, `claim_recorded` and appropriate lineage, disagreement or withdrawal operations. Use `source_times.published_at`, `modified_at`, `retrieved_at` separately. Authority supplies actor and write token. |
| Computational match | `rangeMatchesVersion` links the owning range and exact `PackageVersion`. Use the exact extraction-method identifier and `metadata.applicability` from the evaluator. Add all source evidence IDs used for range facts. Other derived predicates belong in the v4 proof view. |

Start with source ID and bytes, then normalize exact identities, construct entities and source claims, validate with CORTEX, and submit reviewed v3 transactions. The domain rules need an eligible revision and a supported deterministic match. The adapter does not populate matches from unnormalized input. [Exact identity and event policies](policies/DOMAIN_POLICY.md)

The complete [v2 sample](records.json) contains a claim from `synthetic:d001:revision-a1` via `advisoryDefinesAffectedRange` to `synthetic:d001:range-a1`. Both cite `synthetic:d001:evidence-a1`. The same range has two ordinal events and a computed match for the release `pkg:pypi/d001-demo@1.2`. The v3 [initial transaction](examples/transaction-initial.json) declares it and the [correction](examples/transaction-correction.json) removes old eligibility and adds revised evidence.

**Required artifact for integration** — a licensed snapshot manifest with immutable URLs, hashes and retrieval times, documented identifier/alias decisions and one CORTEX-valid v2 batch plus matching v3 source/evidence/revision transactions. Include a correction, a withdrawal and an independently attributed source.

## Person 3 · Graph infrastructure

Use a rebuildable projection of an authorized MNEMOSYNE event log. Every read scope carries `domain_id`, `ontology_version`, `through_sequence` and either a valid instant/window or explicit knowledge-only semantics. An exposure projection also carries the v4 rule pin and exact snapshot fingerprint. Keep a distinct candidate scope and storage location for v5 sandbox data.

| Graph element | Identity and mapping |
| --- | --- |
| `:DomainEntity` with typed labels such as `:Vulnerability`, `:PackageVersion`, `:AdvisoryRevision` | Composite unique tuple `(domain_id, ontology_version, entity_id)`. Keep canonical identifier as a lookup value. Store superclass labels only as derived type closure. |
| `:Claim`, `:Evidence`, `:Derivation`, `:Conclusion` | Do not collapse equal triple values. Use immutable claim/evidence IDs scoped by domain/version. Conclusions and derivations also carry their reasoning context. Use claim nodes or scope-keyed claim projection rows to retain records, status and duplicate same-triple supports. |
| `:Source`, `:SourceSnapshot`, `:SourceRecord` | Composite source identity, snapshot key/digest and independent source record ID. Preserve exact revision and the authoritative v1 evidence references. |
| `:KnowledgeEvent` and `:KnowledgeCommit` | Use `(domain_id,event_id)` and `(domain_id,sequence)`. Preserve who, when, request ID, revision links and the event log digest. |
| Claim structure | `(:Claim)-[:SUBJECT]->(:DomainEntity)`, `[:OBJECT]` for entity-valued objects, literal columns for datatype/value, `[:CITES]` to evidence, `[:ADMITTED_BY]` to the introducing event. Evidence links to source record/snapshot. |
| Ontology relationship projection | Map typed object predicates to allowlisted deterministic relationship types such as `VERSION_OF_PACKAGE`, `DEPENDS_ON_OCCURRENCE` (for `dependencyHasChildOccurrence`), `REVISION_OF_ADVISORY`, `SUPERSEDES_REVISION`, `ADVISORY_DEFINES_AFFECTED_RANGE`. Store original predicate IRI and claim ID on each projection edge. Index source-backed assertion nodes for exact predicate traversal. |
| Proof projection | `(:Derivation)-[:SUPPORTS]->(:Conclusion)` with `[:HAS_PREMISE]` to claim admission or conclusion references. Bind proof view to its cutoff and pin. Keep invalidation reasons with the corresponding historical support. |

Add unique constraints to each composite key above. Add lookup indexes for entity `(domain_id, ontology_version, type_id, identifier)`, claim `(domain_id, ontology_version, predicate_id, subject_id)`, evidence `(domain_id, ontology_version, source_id, source_record_id, revision_key)`, and valid/recorded time boundaries where supported. Design current reports as rebuildable materializations, with history rebuilt or addressed by cutoff. Advance a projection watermark atomically after applying a verified commit, using immutable event IDs for idempotent replay. Verify parity against core outputs after suffix replays and withdrawals.

**Required artifact for integration** — versioned constraints and index migration, allowlisted predicate mapping, idempotent projection/rebuild job and graph/current/historical parity evidence using the D001 event log.

## Person 4 · Context engineering

| Intent | Required inputs and scope |
| --- | --- |
| Resolve an advisory or vulnerability | Authority and exact source ID, or a reviewed alias catalogue. If one source has multiple normalized items, request the disambiguating document item. Label-only and overlapping alias results are ambiguous. |
| Assess one source range | Canonical package PURL, exact release, source advisory revision, range ID, explicit valid instant and historical/current cutoff. A missing version or unresolved package requires clarification. Preserve unsupported ecosystem/range outcomes. |
| Explain repository potential exposure | Stable repository ID scoped to the inventory, vulnerability ID or a canonical release, pinned valid instant/cutoff and available lockfile path evidence. Transitive exposure needs every occurrence edge and a terminal resolution. |
| Compare current and historical reports | Two requested cutoffs, a valid-time scope and source identifiers. Distinguish corrections, withdrawals and disagreements. |
| Look up technique status or association | ATT&CK external ID or STIX object identifier and catalogue revision. A source needs to identify both association endpoints and the context. Retain separate revoked/deprecated flags. |
| Evaluate development representation | Explicitly labelled v5 development request with observed evidence, structured requirements and scoped participants. Keep review catalogues outside the request. Candidate output is experimental. |

**Required artifact for integration** — a versioned intent/slot catalogue with positive, ambiguous and missing-input cases, plus a resolver transcript showing exact canonical IDs, selected cutoff and linked source evidence.

## Person 5 · Agent engineering

Approved read operations use the domain wrapper over core APIs. Use `load_domain(Path("domains/cybersecurity"))`, select the verified snapshot with `DomainBundle.select(store, query)`, and evaluate the scoped normalized range through `Facts.applicability(range_id, package_version_id)`. The standalone range evaluator handles missing versions and unsupported profiles directly. Use `DomainBundle.reason(store, query)` for a frozen point view, `DomainBundle.maintain(store, query).refresh()` for long-lived maintenance and `aion.synapse.proof.explain(view, conclusion_id)` for proof. Read review and disagreement from `TemporalStore.query(query)`. Run v5 `aion.plasticity.evaluation.evaluate` only as a controlled development operation using the approved base pin and isolated reports. Separate authorized ingestion, rule approval and activation from these operations.

| Result | Example and interpretation |
| --- | --- |
| `SUPPORTED` affected version | Synthetic 1.2 at cutoff 1, R01, with sources A1 and B1 and an explicit computed premise. This is scoped version applicability. |
| `SUPPORTED` potential repository exposure | The direct repo resolves through one occurrence to 1.2. Its v4 explanation contains R02, dependent R01 proofs and the attributed assertion chain. [Proof JSON](results/d001-example-proof.json) |
| `NO_MATCH` | Exact 2.0 is outside the A1 interval. Report this specific source scope. A negative evaluation of one range implies no portfolio-wide or application-wide assurance. |
| `UNKNOWN` / insufficient information | A missing target release or version text prevents evaluation. Include unresolved fields and relevant scope. |
| `UNSUPPORTED_RANGE` / `INVALID_RANGE` | GIT ranges are outside the comparator. Structurally invalid supported intervals require data repair. Expose the reason rather than synthesizing a negative. |
| Conflicting evidence | The two primary weakness reports are explicit v3 disagreement rows with separate sources and policy ID. Keep both reports and their provenance visible. |
| `UNSUPPORTED` / no derivation | The maintained direct conclusion becomes unsupported at cutoff 4 after the final source withdrawal. The unrelated repo has no derivation at any cutoff. A fresh reference query has no emitted conclusion for an absent proof. |
| `EVALUATION_INCOMPLETE` / `STALE` | Return the core state and limits. Do not publish partial proof content. |

Include exact source IDs, snapshot/revision, underlying claim IDs, context, rule pin and whether the explanation was truncated. Phrase exposure as potential and scoped to known inventory and evidence.

**Required artifact for integration** — tool operation registry with typed input/output schemas, read/write separation, and transcripts for explicit direct/transitive proofs, missing version, unsupported range, conflicting reports and historical withdrawal.

## Person 6 · Evaluation

The [21 competency questions](competency/questions.json) have stable IDs, expected structured outcomes and associated development experiments. The [v5 cases](evolution/) cover qualified applicability, conditional remediation and ordinary controls. The public wire fixtures and review policy are suitable for integration evaluation. The final independent benchmark and answers remain with Person 6. Use the [observed report](results/d001-experiments.json) for explicit denominators and fixture hashes. Compare frozen replay, proof graphs, retained support, representation loss, inappropriate expansion, and resource-limit outcomes separately.

**Required artifact for integration** — blinded benchmark protocol, immutable independent case inventory and validation criteria, with a separate private answer key. Report group-by-group coverage, source/exposure accuracy, semantic restraint, and proof preservation across a frozen common fixture and independently controlled split.
