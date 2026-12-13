# D004-B · NEXUS completion report

NEXUS proves evidence-backed combined potential exposure for exactly two distinct synthetic vulnerability findings under one declared defensive assurance condition. It binds the two independently grounded member assessments to the same deployment, critical business asset, configuration and valid instant. A shared asset or dependency graph alone produces no combined proof. The output describes the modeled security state under a pinned policy.

## Released implementation

- Baseline integration commit `72aa5a9`, engine commit `7770016`. The D004-A handoff files, previous adapter artifacts, and published v1–v5 schemas are preserved byte for byte.
- `domains/cybersecurity/nexus/nexus-delta.ttl` adds `CombinedExposureAssessment`, `ExposureCondition`, `JointExposureRequirement` and `CombinedExposureEvidence`. The full compiled ontology has **40 classes, 111 predicates and 87 SHACL cardinalities**. The inherited single-vulnerability assessment still requires exactly one vulnerability.
- `src/aion/domains/nexus/vocabulary.py` compiles the four approved clauses in `domains/cybersecurity/nexus/rules.json`: `NX01-member` requires an affected-release proof, approved prerequisites and asset relevance. `NX02-witness` grounds the typed witness. `NX03-conjunction` requires both participating findings and the explicitly eligible condition. `NX04-support` connects a grounded requirement to its combined assessment.
- `src/aion/domains/nexus/engine.py` validates canonical identity and exact scope and filters contradictory/unknown witnesses for proof eligibility without changing the ledger. It retains each finding's attributed applicability proof, alternate witness families, original ledger and eligible reasoning fingerprints, ontology/rule pins and dependent VERITAS decision implications.
- `src/aion/domains/veritas/engine.py` adds optional hooks for a released application ontology and the temporal query setup. VERITAS retains its existing defaults. NEXUS uses the existing tracker, the SYNAPSE reference and maintenance paths, and the same MNEMOSYNE store.
- `src/aion/domains/nexus/simulation.py` evaluates a bounded synthetic change catalog and derives guardrails with proof references from the two evaluated states. Defensive options run on authorized replay forks and retain standard cost, downtime, compatibility and coverage constraints. Costs attach once to each selected action. The engine keeps individual and combined target IDs separate while handling overlapping targets in one portfolio.
- `src/aion/domains/nexus/demo.py` exercises the independent development expectations through actual engine outputs. `tests/nexus/test_composition.py` checks equal-vulnerability identity across two different assessment IDs, explicit scope/valid-time abstention, witness conflict, individual finding withdrawal, historical proofs, guardrail triggers and examples.

Ontology fingerprint `704a2b141fc4ceeb3ae6b83c311f54700e320ba0e1d8e032a81da9c2b9e74afc`. Approved rule fingerprint `b4c1d079b30048523954042d361352a901279e3e971cd026accc2ce69bd29035`. NEXUS policy ID is `nexus:shared-defensive-assurance:1`.

## Observed experiments

| ID | Observed result |
| --- | --- |
| N001 | Two independently grounded findings sharing the same deployment and asset produced no combined proof before registration of a joint requirement. |
| N002 | Compatible member and condition proofs established the composition. Verified protection produced `MITIGATED_UNDER_POLICY`. Losing that protection exposed the already grounded composition as potential exposure. |
| N003 | Separate participant roles with the same vulnerability identity were rejected by the scoped semantic gate. |
| N004 | A mismatched deployment was rejected. A prior world-valid instant outside the witness interval produced insufficiency. |
| N005 | Missing evidence abstained. Opposed attributed witness dispositions produced `CONFLICTING_EVIDENCE` with both sources retained in the review trace. |
| N006 | Withdrawing the final eligible condition witness removed the combined proof. A separate regression test verified invalidation after withdrawing one finding's advisory support. |
| N007 | Withdrawing one of two independently attributed witnesses preserved the proof on the other witness. |
| N008 | New valid evidence restored support. The earlier cutoff reproduced its original proof and decision context. |
| N009 | The omitted-protection proposal derived an active preventive guardrail with links to the combined proof. |
| N010 | The conditional restriction traversed active, held for review, restored active, retired and reactivated states as evidence changed. |
| N011 | A previously unproved synthetic joint condition was supported only inside the proposed-change fork. That created a blocking combined guardrail even though neither participating assessment had an acceptance decision. |
| N012 | The unrelated payments decision remained equal across all cutoffs. An already active independent proposed-change guardrail stayed active when another composition lost an alternative witness. |
| N013 | The overlapping individual-and-combined portfolio chose compatible protective options at 250 synthetic cost units, with 25 minutes parallel or 40 minutes serial. Without the approved compatibility pair it returned `NO_FEASIBLE_OPTION`. |
| N014 | Trusted event-log bytes matched before and after the hypothetical gates and optimization. |
| N015 | Maintained and complete recomputation emitted equal structured compositions at all 11 measured cutoffs. |

## Verification and bounds

The offline starting suite reproduced all **414 prior tests**. The final offline suite passed **426 tests**, zero failures and zero skips. Ruff lint and formatting, mypy, dependency checks and all 25 published schemas passed. Independent JSON Schema validation checked **33 NEXUS wire instances** against published or additive schemas. The demo passed **15/15** experiments. NEXUS adapter conformance had zero diagnostics.

The fixture consumed **375–429 grounded facts** across the 11 measured cutoffs. The captured demo records median maintained and reference-refresh times of **700.430 ms** and **484.659 ms**, respectively. Each median summarizes one observation per cutoff, excluding event admission. These durations characterize a small synthetic demonstration. The release retains the existing SYNAPSE and MNEMOSYNE resource limits.

NEXUS supports defensive assurance composition in one exact deployment/configuration/asset scope, with explicit sources and two participants. It does not provide arbitrary-length composition, real-world exploitability conclusions, production change execution, or any claim of complete coverage. Documented source integrity is local evidence verification. Independent evaluation remains with Person 6.

## Reproduce and integrate

```bash
python -m aion validate-adapter domains/cybersecurity/nexus
python -m aion.domains.nexus demo
python -m aion.domains.nexus request domains/cybersecurity/nexus/integration/prevent-new.request.json
```

The supplementary archive carries the delta, pinned executable code, compiler and verified wire examples, mapping, raw results and notes for Persons 3, 5 and 6. The earlier integration packages stay usable. The role notices are prepared for delivery to the identified team channels.
