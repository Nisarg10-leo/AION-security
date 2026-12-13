# Person 2 · Data acquisition and normalized evidence

Use the identities, source fingerprint rules and evidence requirements in `../common/source/domains/cybersecurity/policies/DOMAIN_POLICY.md`, the exact VERITAS schema in `../common/source/domains/cybersecurity/veritas/ontology.ttl`, and the event and record schemas in `../common/source/schemas/v1`, `v2` and `v3`. The authoritative field examples are the D001 `records.json` and the ordered VERITAS `events/` and two frozen `EventLog.json` files.

| Data feed | Required normalized artifacts |
| --- | --- |
| Package and advisory | Canonical package ecosystem, PURL, exact version token and package/version IDs. Distinct source advisory, revision, affected target/range/events and observed evidence. Keep upstream OSV/GHSA/CVE references and alias review under source policy. |
| Repository and deployment | Stable repo, exact lockfile snapshot and explicitly resolved occurrences scoped to that same snapshot. Service/deployment links, business asset ID and verified lineage evidence. Public logical scope is enough for the demo. |
| Assumption and control test | Assessment, exact release/configuration, control ID, required assumption, verdict/method, reviewed source family and immutable source revision. `scoped-functional-test` is the supported effectiveness policy. Mere configuration is an explicit negative control. |
| Original bytes and time | V1 `source_id`, `source_record_id`, fingerprint, locator and immutable observed bytes with SHA-256. V3 retains publication/modification/retrieval, effective validity and authorized commit time separately. Label unknown and conflicting values. |
| Corrected or withdrawn assertions | Add evidence revisions with original source identity, retained raw bytes and precise validity. Use the actual v3 transaction types and stable request IDs. Maintain independent support paths. |
| Options and change catalog | Signed-off typed modeled deltas tied to exact assessments, approved evidence, distinct business scope, compatible pairs and explicit serial/parallel scheduling. Costs and downtime must have documented provenance and units. |

**Acceptance artifact** Supply a frozen source inventory with licenses, immutable revision locators and hashes, a data-to-ontology field map, and reproducible v2/v3 examples accepted under CORTEX and MNEMOSYNE. Include an evidence correction, withdrawal, duplicate delivery, same-scope contradiction and an explicitly unresolved record. The bundled fixtures provide testable shapes. The authority to admit new real evidence remains with the owning workflow.
