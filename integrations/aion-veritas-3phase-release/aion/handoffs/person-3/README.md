# Person 3 · Neo4j projection specification

Use the actual scoped export from `aion.domains.convergence graph-export`. The attached reference fixture is the synthetic PREVENT cutoff 5. The versioned RDF class/predicate mapping is in `reference-load/ontology-map.json`, with base and extended mappings under `../common`. The Core event ledger and pinned proof and decision results remain authoritative. This projection is rebuildable.

| Projected record | Required identity and properties |
| --- | --- |
| Every node | `:AionNode`, composite unique `(scope,node_key)`, typed label, `kind`, stable `id`, and canonical `detail_json`. Scope hashes scenario, exact cutoff and source snapshot fingerprint. Keep one materialization per scope. |
| RDF entity | Physical label `Rdf<ClassLocalName>`. `id` is the v1 entity ID and `node_key` adds the record label. `detail_json` retains original/additional type IRIs. |
| RDF predicate | Every claim has a stable `:AionAssertion` node with full predicate IRI, status, source and validity in the payload. Object predicates get a `:AION_EDGE` convenience projection of valid, accepted/reported facts with `predicate` equal to the mapped local token and `assertion_id` carrying exact support. Typed literals use `datatype` and `value` columns on the assertion. |
| Claims and evidence | `SUBJECT`, `OBJECT` and `CITES` retain independent same-triple supports. `:AionEvidence` keeps source ID, record revision, digest and source times in the payload. `status=not_visible_in_scope` denotes archived admissions with no current assertion edge. |
| Ledger | `:AionCommit` keyed by request ID, `:AionEvent` keyed by authoritative event ID, numbered per scope. `CONTAINS_EVENT`, `AFFECTS` and `ATTRIBUTED_TO` track immutable source history, never a separately writable adjudication history. |
| Proof, decision and change | `:AionConclusion`, `:AionDerivation`, `:AionDecision`, `:AionAssessment` and `:AionDecisionChange`. Ordered event identity, justifications, per-assessment release/asset proof IDs, invariant and evidence links, and scope are retained. |
| Guardrail and gate | `:AionGuardrail` uses the immutable revision digest as its ID and retains the stable guardrail ID in the payload. It links to prior revision, protected asset, affected decision, mandatory invariant and evidence. `:AionGate` uses approved change ID within scope and links to affected decisions. |

Uniqueness and indexes in `load.cypher` target the composite primary key, scoped kind and ID, and scoped kind and status. The edge digest uniquely represents scope-local endpoints, predicate and supporting assertion. In this reference, idempotent edge MERGE is scoped by endpoints and digest. Use one importer process per scope. Introduce role-specific time/source indexes only after the workload PROFILE warrants them.

## Load the verified reference rows

The projection generator was exercised, including counts, endpoint integrity and deterministic replay. The supplied integration has since been loaded and queried against Neo4j Community 5.26.35. The three D004-A scopes matched their pinned counts, all eight read-only workloads ran for 20 measured iterations after three warmups, and eight actual `PROFILE` plans were saved. The four NEXUS reads ran for 20 measured iterations after three warmups across the 11 pinned cutoffs, with four `PROFILE` plans. The full outputs are [P3 D004-A workloads](../../../verification/team-completion/p3-person3-workloads.json), [P3 NEXUS workloads](../../../contributions/p3/integration/results/nexus-workloads.json), and the [integration report](../../../INTEGRATION_REPORT.md). This validates the local synthetic integration only. Use a disposable approved database for any new load. Put `nodes.csv` and `edges.csv` from `reference-load/` into that instance's configured local import directory, then run this from the Person 3 folder. Let cypher-shell prompt for the test account credentials.

```bash
cypher-shell -d neo4j -f reference-load/load.cypher
```

To regenerate CSVs, run from `common/source`.

```bash
python -m aion.domains.convergence graph-export --scenario prevent --sequence 5 --out /tmp/aion-graph-5
python -m aion.domains.convergence graph-export --scenario veritas --sequence 3 --out /tmp/aion-graph-3
```

Import one file pair at a time. Each uses unique scope keys in `scope.txt`. The accompanying `scope-manifest.json` identifies the exact ledger selection and rule/ontology pins. Fetch a historical view by importing its own exact scope. Earlier and later scopes coexist without mutating one another. A correction or retraction removes current assertion and subtype convenience edges at the new cutoff. The event, original admission and retained archive stay available as projected nodes. Guardrail history is reconstructed in sequence over the private fixture ledger. Mark a materialization complete in your deployment only after checking node/edge counts and all required scope keys. Competing writes, production graph migration and deletion behavior are outside this reference loader.

## Workload and evidence required

Run `workloads.cypher` in the official shell or driver with `workload-parameters.json`. The default parameter set expects the VERITAS cutoff 3 scope with cutoff 2 also loaded for Q6. For retirement and guardrail results, switch `scope` to the supplied PREVENT cutoff 5 scope. Compare outputs to the matching pinned application result. Capture actual `PROFILE` plans, rows and DB hits, parameter values, cold/warm result counts, p50/p95 after setup/warmups, dataset counts, version/edition and environment. Include the declared Bitemporal cutoff and exact path bounds. The reference worktree does not measure Neo4j. See the official loading, constraint and profiling syntax. [LOAD CSV](https://neo4j.com/docs/cypher-manual/current/clauses/load-csv/) · [Schema constraints](https://neo4j.com/docs/cypher-manual/current/schema/constraints/create-constraints/) · [Execution plans](https://neo4j.com/docs/cypher-manual/current/planning-and-tuning/execution-plans/)

**Acceptance artifact** Supply the applied schema, eight query outputs and PROFILE files, workload latency table, replay/withdrawal parity and the local versioned import instructions.
