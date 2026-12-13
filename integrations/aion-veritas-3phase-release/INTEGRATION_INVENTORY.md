# Integration inventory

Input hash and archive sizes are recorded in `INPUT_MANIFEST.json`. The audit Markdown was treated as evidence of earlier verification. The milestone brief directed the integration. Archives were extracted into separate read-only source inputs for integration work.

| Workstream | Inspected source and entry point | Data and version boundary |
| --- | --- | --- |
| P1 | `aion.domains.sentinel`, `aion.domains.nexus`, `aion.domains.convergence`; bundled source, hashed dependencies, fixture log and offline HTML | `ad9f36e`; Core v1–v5; `dashboard.1`, `veritas.1`, `prevent.1`, `nexus.1`, `sentinel.1`. The frozen frontend index has 12 exact CLI examples with explicit scope and snapshot pins. |
| P2 | `src/pipeline/run_pipeline.py`, `src/adapters/build_handoff_bundle.py`, `src/validation/validate_aion_handoff.py`, five test files | Lightweight `aion_handoff_p2` with two CORTEX v2 batches, seven v3 transaction envelopes and `prevent.1` catalog. No trustworthy Git metadata in supplied ZIP binds it to the reported revision. Runtime identity is the archive hash. |
| P3 | `veritas_graph/{reader,person3_reader,nexus_reader,projector}.py`, `scripts/load_person3_projection.py`, `scripts/load_nexus_projection.py`, `graph/*queries`, two test files | Exported D004-A scopes and NEXUS cutoffs 3–13, against NEXUS `72bdcbf`. Neo4j Community 5.26.35 from the documented scope. P3 includes duplicated upstream source and Windows setup. Saved benchmark artifacts are attributed to P3. |
| P4 | `aion_context.pipeline.resolver.ContextResolver`, ten stages, `adapters/`, `registry.TrustedRegistry`, test and fixture corpora | D004-A entities and historical/policy pins, seven typed intents, twelve saved transcripts and public question dataset. Audit-reported test results are separate from new runs. |
| P5 | `aion_person5.controller.Person5Controller`, typed runtime port, `scripts/p5_review_demo.py`, web prototype | Deterministic D004-A controller; the web reference uses preconfigured data and does not connect to Core. Archive includes older P1/P2 copies. The integration uses the controller and reuses the shell styling with live responses. |
