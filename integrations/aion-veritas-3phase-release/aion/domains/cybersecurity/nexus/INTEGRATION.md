# NEXUS supplementary integration

D004-A remains the engine and interface baseline. The new adapter is opt-in at `https://aion.example/cybersecurity/nexus-v1`. The earlier D001 and VERITAS adapters, published v1–v5 schemas, fixture IDs and dashboard contracts retain their versions. The two-finding fixture and NEXUS request and response shapes are separate. [Run local examples](README.md)

## Authority, proof and eligibility

| Rule | Input | Output |
| --- | --- | --- |
| `NX01-member` | One existing VERITAS affected-release proof, verified asset relevance and an admitted known prerequisite | An eligible member linked to its explicitly evidenced business asset |
| `NX02-witness` | Source witness of the joint assurance condition, with an attributed confirmed disposition eligible at the selected cutoff | A supported condition witness |
| `NX03-conjunction` | Both declared member roles, both eligible at the same evidenced asset, plus the typed requirement's supported condition witness | A joint requirement derivation grounded in both findings and the necessary condition |
| `NX04-support` | The approved joint requirement and a proof of that requirement | A relationship from the combined assessment to its supported requirement |

The rule registry pins the compiled ontology fingerprint and approved program. CORTEX validates cardinalities and typed roles. A scoped semantic gate additionally checks that separately resolved canonical vulnerability identifiers differ, that member roles match the declared pair and that the requirement, assessments and condition share the declared deployment, asset and configuration. Valid-world time and recorded knowledge time are selected separately by MNEMOSYNE.

SYNAPSE consumes a conservative read-only projection that excludes witnesses outside the declared valid-time scope and suppresses contradictory eligible witness premises. The raw MNEMOSYNE log still contains the evidence history. Responses retain both source snapshot and eligible reasoning snapshot fingerprints. Raw contradictory evidence appears in `condition_reviews` with citations. Independently attributed alternative witnesses each ground a separate sufficient proof. Each individual proof retains the exact package release and advisory references. Unresolved evidence returns insufficiency or conflict. `NOT_ESTABLISHED` covers the absence of a declared joint requirement or positively verified refutation of all declared conditions. The latter requires both member scopes still be grounded before the gate treats it as verified clearance.

## Person 3 · Graph projection

Use the [actual RDF mapping](integration/ontology-map.json) and the D004-A scoping pattern. Add `CombinedExposureAssessment`, `JointExposureRequirement`, `ExposureCondition` and `CombinedExposureEvidence` to the projected entity labels. Serialize request results separately from scope-local archived claims. Scope version is `nexus-v1` and keys include scenario, ontology, valid time and snapshot. Retain the original Core identifiers, rule pin, original ledger fingerprint and reasoning projection fingerprint.

- Project `combinedFirst` and `combinedSecond` to the existing `ExposureAssessment` nodes. Link the `combinedSupportedBy` result to each sufficient requirement and actual derivation ID.
- Keep `jointCondition` separate from `jointHasWitness`. Link witnesses to existing v1 evidence and provenance. Store verification and raw contradiction statuses from the application results; a raw positive record needs eligible projection support.
- The `combinedAffectsDecision` relationship is optional and follows the original decision ID. Guardrail versions link to the evaluated composition, business asset, change ID and supporting proof IDs. Nesting or adjacency in Neo4j grants no authority to declare an exposed scope.
- Measure lookup latency and plans for participant pair, current/historical supporting witnesses, relevant decisions and guardrail versions with independently chosen sizes. Neo4j is a rebuildable projection and the Core event log remains authoritative.

## Person 5 · Command Center and local gate

The wire version is `nexus.1`. Use the [request schema](integration/Request.schema.json) and [response schema](integration/Response.schema.json). Every operation takes an exact knowledge cutoff and valid instant.

| Operation | Examples |
| --- | --- |
| `assess_combined` | [Request](integration/combined-assessment.request.json) · [Grounded response](integration/combined-assessment.response.json) |
| `evaluate_combined_change` | [New violation request](integration/prevent-new.request.json) · [Blocking response](integration/prevent-new.response.json) · [Verified clearance response](integration/prevent-retirement.response.json) |
| `evaluate_defensive_portfolio` | [Request](integration/counterfactual.request.json) · [Ranked response](integration/counterfactual.response.json) |

Use `aion.domains.nexus.demo.run_request` with the released `NexusSession` and approved synthetic catalog for a callable local integration. Unknown IDs, malformed requests, invalid composition, unavailable cutoff and incomplete reasoning have explicit error codes. Present `GateResult.status` as policy, separately from transport errors. A synthesis guardrail can be created even when neither finding has an acceptance decision. Historical transition views use `simulation.Lifecycle.observe` over accepted cutoffs. Snapshot contexts for before and hypothetical records are separate.

The optimizer uses the existing typed VERITAS `Options` request and evaluates all admissible option subsets using separate authorized replay forks and the actual scoped reasoner. It uses deterministic cost ranking and explicit parallel or serial downtime. Assessments can overlap; counts identify unique requested target IDs and cost is charged once per option. The engine does not estimate financial loss per finding or per proof.

## Person 6 · Evaluation

The [public oracle](development-expectations.json) defines expected states separately from the implementation and generated results. Replay `N001–N015` with `python -m aion.domains.nexus demo` and compare original cutoffs, composition proof IDs, alternate witness sources, maintenance and reference output parity, and trusted-log digest. The CLI records wall-clock update/reference durations and grounded fact counts per cutoff. Those are engineering measurements on one fixture, with no benchmark generalization claim.

Supply separately held cases for incompatible scope, repeated identifiers, missing or contradictory eligible evidence, jointly insufficient controls, independent alternative witnesses, and loss/restoration of either finding. Track misleading guardrail retirement and false expansion separately from blocked/cleared proposals. Person 6 retains the held-out answer key.
