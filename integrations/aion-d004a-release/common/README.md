# AION D004-A pinned integration release

**Source engine commit** `7770016508d4de483c6ea40b2d86f8d4d9bd1c46` on `domain/cybersecurity-veritas`. The standalone archives carry an allowlisted Git snapshot of that engine plus the D004-A projection and dashboard facade. The release contains only repository-owned synthetic development data. Holdout sets and credentials belong outside this package.

| Status | Included capability |
| --- | --- |
| VERIFIED | D001 and VERITAS CORTEX bundles, canonical synthetic fixtures, v1–v5 Core schemas, VERITAS/PREVENT wire examples, frozen event logs, deterministic CLI demos and the D004-A dashboard/projection outputs. |
| PROVISIONAL | Reference Cypher loader and workload specification pending parity and PROFILE on Person 3's approved local Neo4j version. |
| PENDING | Production dataset integration, live dashboard deployment and Person 6's independently authored holdout evaluation. HOMEOSTASIS candidate activation is outside the released engine. |

## Open a standalone archive

From the extracted archive root run `sha256sum --check MANIFEST.sha256`. To install, use Python 3.12 on a compatible Linux environment. The repository lock pins runtime and developer dependencies. The package includes source and the lock. It expects an existing Python environment or an external offline wheelhouse.

```bash
cd common/source
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index --find-links /path/to/wheelhouse -r requirements-genesis.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m pytest -q
python -m aion.schemas --check
python -m aion.domains.cybersecurity
python -m aion.domains.veritas demo
python -m aion.domains.veritas.prevent_demo demo
```

For an independent JSON Schema recheck, run `python common/validate.py` from the archive root with the separately installed `jsonschema` 4.10.3 validator.

With the locked dependencies already installed, `PYTHONPATH="$PWD/src"` from `common/source` also works. Python rules and demos perform no network access. The local change gate may return a nonzero policy exit as part of a successful demonstration. See the Person 5 walkthrough.

## Authoritative contract inventory

- `source/domains/cybersecurity/ontology.ttl`, `schema.ttl` and `shapes.ttl` carry the D001 ontology and shapes. `source/domains/cybersecurity/veritas/ontology.ttl` is the compiled additive release with inline SHACL. `PINS.json` records namespace, digest, structural fingerprint, ontology version, approved rules and cardinality counts. The two ontology-map JSONs enumerate every class, predicate signature and SHACL cardinality path. PREVENT guardrails and proposed changes are application models. The pinned source has no separate PREVENT RDF schema to export, so those governed records use the existing guardrail, catalog and gate JSON Schema.
- `source/schemas/v1` contains the published ClaimRecord, EvidenceRecord, entity, ontology and legacy result schemas. `source/schemas/v2` contains the adapter and admission envelopes. `source/schemas/v3` contains event transactions, event logs, bitemporal snapshots/diffs and query schemas. `source/schemas/v4` contains the approved-rule, proof and reasoning-result schemas. V5 contains experimental PLASTICITY contracts.
- `source/domains/cybersecurity/veritas/integration` contains the six original analytical request/response pairs and per-operation schema entry points. `source/domains/cybersecurity/veritas/prevent` contains the approved mutation catalog, its synthetic event log, gate inputs/outputs and guardrail schema. `schemas` exports standalone JSON Schema from the actual application model classes and adds only the D004-A dashboard envelopes.
- `source/domains/cybersecurity/veritas/events` contains the exact committed VERITAS transactions. `integration/EventLog.json` and `prevent/EventLog.json` in that directory are the two authoritative frozen histories. In the VERITAS timeline, scenario costs, downtime, independence and compatibility travel with the verified options request. Expected development outputs are in `development-expectations.json`, `demo-results.json`, and `prevent/expected.json`. The D001 adapter retains its separate v1 examples.
- `VALIDATION.json` records the reproduced baseline and release checks. The archive root manifest records the hash of every enclosed file. All checked artifacts describe synthetic and modeled outcomes.

For graph consumers the Core ledger, CORTEX-normalized records and pinned SYNAPSE results remain authoritative. Neo4j and dashboard cursor state are rebuildable projections.

## D004-A scaling

[Measured results and limitations](PERFORMANCE.md) · [Raw timings and profiles](scaling-results.json).
