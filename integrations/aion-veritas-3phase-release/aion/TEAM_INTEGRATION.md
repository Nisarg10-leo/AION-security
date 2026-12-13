# Team integration

PLASTICITY adds opt-in v5 structured observation, gap assessment, candidate and evaluation interfaces. Existing v1–v4 wire contracts remain available. Domain and adapter logic remain with the owning teams.

| Workstream | Integration handoff |
| --- | --- |
| Domain ontology and rule owners | Supply the CORTEX ontology snapshot, reviewed aliases or equivalent composite roles, semantic intent reviews and an explicit SYNAPSE pin. Inspect additive candidate diffs before governance. |
| Acquisition and normalization | Submit typed source-derived requirements, resolved participants, source validity, recording metadata and citations to observed evidence. Preserve original unmapped terminology and distinguish missing fields. |
| Neo4j and storage | Keep authoritative temporal records separate from experimental candidate entities and assertions. Preserve the base/candidate fingerprints and original citation links in any offline evaluation projection. |
| Context resolution | Supply a pinned ontology and historical query. Treat sandbox representations and supplemental rule outcomes as experimental inputs. |
| Applied vulnerability impact agent | Preserve source status and proof qualifications. Candidate coverage and ranking carry no authority to assert facts or change a production vocabulary. |
| Independent evaluation | Supply independent reference interpretations and final holdout tasks after policy freeze. Keep separate development questions for ranking and inspect candidate provenance, regression counts and resource failures. |

The deterministic provider runs locally. A future proposal provider can return v5 bytes through the same validation boundary. No paid credentials are required for the fixtures.

[Validated integration examples](docs/contracts/plasticity-adapter.md) · [V5 schemas](schemas/v5) · [Research protocol](docs/research/protocol.md)

## D001 applied cybersecurity domain

The first executable applied adapter lives in [domains/cybersecurity](domains/cybersecurity/README.md). Use the v2 CORTEX bundle with nested v1 records, the v3 event log and query examples, the approved v4 program, and the v5 development observations. Run `python -m aion validate-adapter domains/cybersecurity` and `python -m aion.domains.cybersecurity --out /tmp/aion-d001` from the repository root.

The [D001 handoff](domains/cybersecurity/HANDOFF.md) specifies exact inputs, examples and required integration artifacts for Persons 2–6. [Domain completion report](docs/milestones/d001-cybersecurity.md)

## D002/D003 and PREVENT

The [VERITAS adapter](domains/cybersecurity/veritas/README.md) adds evidence-backed decision reassessment, defensive options and conditional guardrails. The [team integration contract](domains/cybersecurity/veritas/INTEGRATION.md) carries the versioned request and response schemas, six verified read-only operation examples, the catalog and guardrail formats, and a local mock CI gate. Run both `python -m aion.domains.veritas demo` and `python -m aion.domains.veritas.prevent_demo demo` offline.

## D004-A · CONVERGENCE

Use the [pinned release instructions](handoffs/common/README.md) and the role notes for [data](handoffs/person-2/README.md), [Neo4j](handoffs/person-3/README.md), [context](handoffs/person-4/README.md), [command center](handoffs/person-5/README.md) and [evaluation](handoffs/person-6/README.md). The common release pins the engine and fixtures at `7770016`. The dashboard wrapper reads the two validated fixture histories and passes typed analysis to VERITAS and PREVENT. The Core ledger and pinned outputs remain the source of truth.

## D004-B · NEXUS

The [NEXUS supplement](domains/cybersecurity/nexus/INTEGRATION.md) publishes an opt-in two-finding defensive assurance adapter. The `nexus.1` interfaces carry combined proofs, proposed-change decisions and mixed mitigation targets alongside the earlier D004-A contracts. See the [role notices](domains/cybersecurity/nexus/TEAM-NOTICES.md) for Persons 3, 5 and 6 and run `python -m aion.domains.nexus demo` offline.
