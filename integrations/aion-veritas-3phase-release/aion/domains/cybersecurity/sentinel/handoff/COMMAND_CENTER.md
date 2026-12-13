# Command Center supplement for Persons 4 and 5

Retain the D004-A `dashboard.1` and D004-B `nexus.1` consumers. Use `sentinel.1` for the additive local Command Center. Requests carry an explicit world-valid timestamp and accepted transaction cutoff. The response context records the ontology, rule pin and eligible snapshot fingerprint. `ledger_snapshot_fingerprint` identifies the unfiltered knowledge snapshot. Use both when storing evidence views. Match SENTINEL and NEXUS history by scenario and accepted event identity.

Run the demo to generate exact request and response pairs and JSON Schemas under `command-center/`. Exercise a released request from the AION repo root.

```bash
python -m aion.domains.sentinel request ./sentinel-demo/command-center/block.request.json
```

| Operation | Example stems | Presentation |
| --- | --- | --- |
| `list_vulnerability_findings` | `findings` | Each row is an evaluated finding in one deployment, release and asset scope. Show applicability, asset relevance, proof IDs and citations. |
| `list_combined_assessments` | `combined` | Display two findings, configuration, typed condition, evidence-backed status and affected decisions. |
| `inspect_supporting_proofs` | `proof` | Render the Core explanation's derivations, premises, rule IDs and evidence. A successful empty list means no supported combined conclusion at that scope. |
| `list_preventive_guardrails` | `guardrail-history` | Show versions by evaluated cutoff. Select the latest eligible version per guardrail ID for the active view. Include invariant, asset, evidence, retirement criteria and estimated expiry of verified protection where available. |
| `evaluate_proposed_change` | `block`, `pass`, `insufficient`, `review` | Show the PREVENT status and compare the before and isolated hypothetical views. Treat the hypothetical snapshot as scoped to that operation. |
| `replay_evidence_event` | `replay` | Advance a local cursor by exactly one release-approved commit ID. The response returns the v3 commit, from/to scopes and updated context. Only the client view advances. |
| `reconstruct_historical_decision` | `historical-decision` | Show the selected earlier decision, date of observation, rule and ontology pins, assumptions, status and source references. |
| `compare_defensive_options` | `options` | Display modeled budgets, evaluated alternatives, selection, uncertainty and unique requested target IDs. Use synthetic units. |
| `inspect_quarantine` | `quarantine` | Show unactioned or rejected proposal attempts. Label quotes and model metadata as untrusted. Prior unapproved attempts can remain in the audit history after a later approval. |

`Response.error` is a request or service state. The gate's `status` is the modeled policy verdict when a result exists. `UNKNOWN_ID` covers an unlisted change or a replay request for an unapproved commit. An unavailable cutoff yields `UNAVAILABLE_SCOPE`. Incomplete reasoning returns `INCOMPLETE`. Request wire input is capped at 64 KiB. Person 4 can use the audit labels and proof references as provenance boundaries. Person 5 can use the schemas and examples as integration acceptance inputs.

The demo uses an in-memory ledger and approved synthetic catalog. It runs without a remote model service. The provider has no review or write capability. The interface consumes `run_request(runtime, wire)` and supplies a typed JSON response.
