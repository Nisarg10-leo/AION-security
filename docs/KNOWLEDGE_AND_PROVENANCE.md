# Knowledge and provenance plan for Person 5

## Purpose

VERITAS decisions depend on sourced facts about vulnerabilities, assets, deployment state, controls, business criticality, evidence, and prior risk decisions. P5 consumes those facts through approved AION contracts; it does not create a competing knowledge graph or fill missing evidence with generated text.

## Knowledge inputs

- **Person 2 handoff:** `integrations/aion-data-eng/data/bundles/aion_handoff_p2/` contains CORTEX v2 D001/VERITAS adapters, seven v3 transactions, and a `prevent.1` catalog. It is the source-grounded data handoff. Its pins, contents, reported validation, and freshness limits are in [Person 2 handoff review](PERSON2_DATA_HANDOFF.md).
- **D004-A controller fixture:** `integrations/aion-d004a-release/` contains the lead's pinned local synthetic VERITAS/PREVENT histories, schemas, pins, and request/response examples. This is the P5 controller demo source, separate from P2's transaction bundle.
- **Older samples:** `data/raw/osv/`, `data/raw/nvd/`, and `data/fixtures/orders/` are supplemental. They are not mapped to either handoff.

Person 2's report says its handoff passed schema and AION engine validation. P5 has not rerun that validator. The full raw/normalized corpora described in the report are not included in the shallow clone; the AION handoff bundle is included.

## Keep these knowledge streams distinct

1. **Published vulnerability facts:** advisory identity, affected product/version ranges, publication/update dates, and source references from OSV, NVD, or vendor advisories.
2. **Environment facts:** exact component/version, service, deployment, exposure, and change-event records for a synthetic or authorized environment.
3. **Control and decision facts:** the control claimed as a compensating measure, evidence supporting it, the accepted-risk decision, its scope, and review conditions.
4. **Business context:** critical assets, impact bounds, continuity constraints, and modeled cost or downtime, with owner and source.

A vulnerability advisory does not establish that a deployment contains an affected version, that a path is reachable, or that exploitation occurred. Those require separate environment evidence and AION's approved assessment.

## Provenance rules

- Preserve original source/record IDs, snapshot IDs or content digests, source dates, extraction method, licenses, and temporal context.
- Keep source publication/modification times separate from retrieval/observation and transaction times.
- Keep source claims and conflicting claims distinct; retain epistemic status and explicit unknown validity.
- Do not emit predicates reserved for AION reasoning as acquisition facts. Person 2's field map identifies this boundary.
- Preserve missing, stale, uncertain, and rejected information. Absence of evidence is not evidence of safety.
- The optional local LLM only routes tasks to a fixed operation. Its selection is not evidence, does not replace citations, and cannot override Core results.
- Do not join P2, D004-A, orders, or raw advisory records by name/CVE similarity alone. Require an approved identity and environment mapping.

## Next knowledge work

1. Get the approved Core/P3 read adapter for the P2 bundle and v3 history.
2. Keep P2 history and D004-A demo history separate unless an owner supplies a compatible bridge.
3. Preserve IDs, hashes, validity, event/revision links, and citations when using records.
4. Pin the bundle, ontology/rule versions, scenario sequence, and outputs for Person 6.
