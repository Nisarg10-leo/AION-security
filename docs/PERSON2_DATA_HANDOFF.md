# Person 2 data-engineering handoff

## Checkout identity

- Repository: [Rashi-08/aion-data-eng](https://github.com/Rashi-08/aion-data-eng)
- Local shallow checkout: `integrations/aion-data-eng/`
- HEAD: `890a50665950281c834746bf114081f6d02f2d96` (`2026-12-12T14:59:55+05:30`)
- P5 has not modified the Person 2 checkout.

## Reusable handoff

`integrations/aion-data-eng/data/bundles/aion_handoff_p2/` contains:

| Artifact | Contents |
| --- | --- |
| `d001_adapter/` | CORTEX v2 manifest, ontology, and batch: 28 entities, 6 evidence records, 130 claims |
| `veritas_adapter/` | CORTEX v2 manifest, ontology, and batch: 27 entities, 3 evidence records, 149 claims |
| `transactions/` | Seven ordered MNEMOSYNE v3 transactions covering six scenarios, including correction, withdrawal/rejection, duplicate delivery, VERITAS baseline, same-scope contradiction, and unresolved/unsupported data |
| `prevent_catalog.json` | Two approved `prevent.1` change entries |
| `handoff_summary.json` | Source examples, counts, pins, and scenario order |

The bundle includes selected OSV/NVD/CWE/MITRE examples, along with separate VERITAS evidence and decision records. Person 2's field map preserves source IDs, snapshot hashes, timestamps, licenses, epistemic status, and explicit unknown validity. It also reserves derived exposure predicates for AION reasoning rather than emitting them as acquisition facts.

## Reported validation and compatibility

Person 2's checked-in `reports/aion_handoff_validation.json` reports 357 schema instances passing, both adapters validated by CORTEX with facts validated, and all seven v3 transactions committed by AION. P5 has not rerun that validator.

The P2 VERITAS ontology version and Turtle SHA-256 match the D004-A release's pin (`https://aion.example/cybersecurity/veritas-v1`, SHA-256 `17f9051d...`). Ontology compatibility does not make the P2 temporal transactions interchangeable with the D004-A dashboard history.

P2 supplies v3 transaction requests; D004-A's `dashboard.1` Runtime loads its own frozen `EventLog.json` and catalog. Their PREVENT IDs differ too. Keep the histories, cursors, and catalogs separate until Core/P3 provides an approved bridge.

## Snapshot limits

The shallow checkout is about 3 MB. Its `data/raw/` and `data/normalized/` directories are empty; the large corpora described in Person 2's reports are not included. The P2 handoff bundle, mappings, manifests, and reports are included.

The P2 report marks OSV snapshot `20261211T202925Z` stale as of its recorded check; NVD, CWE, and MITRE are reported current at that check. These are timestamped report findings, not live freshness checks.

## P5 use

Use P2 as the source-grounded vulnerability/weakness/technique and VERITAS evidence handoff through Core/P3's approved read path. Keep D004-A's built-in synthetic scenario as the current P5 controller demo. P5 does not duplicate Person 2 ingestion or Person 3 projection.
