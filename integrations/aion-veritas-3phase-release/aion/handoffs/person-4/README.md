# Person 4 · Context resolution and analytical tasks

The exact application schemas and examples live in `../common/source/domains/cybersecurity/veritas/integration/` and `prevent/`. The [standalone typed models](../common/schemas) are generated from those same accepted classes. Use `veritas.1` and `prevent.1` values as documented. `dashboard.1` is a fixture facade for display and reset.

| User intent | Resolve before calling | Available result |
| --- | --- | --- |
| Assess exposure | Exact typed assessment ID (deployment, finding, release, asset and configuration), definite valid time and known commit cutoff | `assess_exposure` with attributable findings and prerequisites. |
| Review risk decision | Stable decision ID, policy/rule version and selected scope. Query returns the recorded pin and active assessment separately. | `assess_risk_decision`. |
| Explain a decision change | Decision ID, two known cutoffs and the same world-valid instant | `explain_decision_change` with causal event IDs, changed evidence and remaining support. |
| Explain a guardrail | Approved change ID, selected scope and its stable guardrail ID or immutable revision digest | `guardrails` from the dashboard facade or PREVENT lifecycle replay. Look up invariant, asset, evidence, expiry and earlier versions. |
| Evaluate proposed change | Exact approved catalog ID and scope | PREVENT gate with a block, pass, review or insufficient-evidence result. Unmapped changes require evidence review and appropriate catalog admission. |
| Reconstruct history | Stable decision ID, world time and exact ledger cutoff | `reconstruct_historical_assessment`. |
| Compare mitigations | Scoped assessment IDs, approved options, cost/downtime bounds with units, serial/parallel downtime, and explicitly compatible pairs | `evaluate_defensive_options`. Business inputs are mandatory even when only one candidate is supplied. |

Use canonical PURL and release normalization from D001. The fixture uses `synthetic:veritas:assessment-checkout`, `synthetic:veritas:decision-checkout`, `synthetic:veritas:critical-payment-data` and `synthetic:prevent:remove-checkout-primary`. Resolve names through trusted typed lookup. Same package name across registries, different configurations, copied supplier statements or unpinned dates/versions are ambiguity cases. Missing scope, evidence or constraints calls for a clarification or explicit abstention. Control presence and an accepted risk provide distinct facts from observed control effectiveness.

**Acceptance artifact** Integrate exact typed slots and cutoff selection with verified example transcripts for the seven intents, plus ambiguous identity, missing prerequisite, unsupported proposed change, conflicting reports and missing business constraints.
