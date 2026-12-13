# AION D001 cybersecurity adapter

D001 is a synthetic, evidence-backed vulnerability applicability and potential repository exposure demonstration. It uses the existing CORTEX, MNEMOSYNE, SYNAPSE and PLASTICITY interfaces. The base ontology has 23 classes, 42 predicates, 29 SHACL cardinality paths and five executable positive rules.

From the repository root, using the Python 3.12 environment in the [project README](../../README.md), run

```bash
python -m aion validate-adapter domains/cybersecurity
python -m aion.domains.cybersecurity --out /tmp/aion-d001
python -m aion temporal-query domains/cybersecurity/examples/EventLog.json domains/cybersecurity/examples/HistoricalQuery.json
```

The D001 command exits 0 when all 16 controlled checks match. It writes the full CORTEX decision, SYNAPSE proofs and views, and PLASTICITY candidate reports. `--build-fixtures` explicitly regenerates the checked-in adapter JSON, combined Turtle and versioned fixtures. Regenerate the [zoomable diagram](ontology.svg) with `python -m aion.domains.cybersecurity.diagram` and Graphviz `dot`. The diagram reads the actual compiled ontology.

| Artifact | Purpose |
| --- | --- |
| [CORTEX manifest](cortex-manifest.json), [Turtle modules](schema.ttl), [SHACL shapes](shapes.ttl), [combined ontology](ontology.ttl), [synthetic records](records.json) | Core-conforming adapter. `ontology.ttl` concatenates the two authored Turtle sources. The v2 manifest pins the ontology digest and cardinality requirements. |
| [Approved rules](rules/d001.json), [historical and current fixtures](examples/), [proof example](results/d001-example-proof.json) | v4 rules and v3 history with attributed v1 assertions. The domain loader pins the reviewed ontology fingerprint and rule program. |
| [Standards](mappings/STANDARDS.md), [predicate dictionary](mappings/PREDICATES.md), [policy](policies/DOMAIN_POLICY.md) | Local mappings, exact vocabulary and release/withdrawal rules. |
| [Competency questions](competency/questions.json), [v5 development requests](evolution/), [observed experiments](results/d001-experiments.json) | Public development evaluation, separate from the independent final benchmark. |
| [Team handoff](HANDOFF.md), [completion report](../../docs/milestones/d001-cybersecurity.md) | Person 2–6 integration contracts, executable commands and full verification. |
