# D002 · VERITAS and PREVENT

VERITAS traces approval for recorded risk acceptance to the software release, the affected business asset and the required control evidence at a specified time and knowledge cutoff. PREVENT evaluates explicit hypothetical changes and derives conditional restrictions from those results.

## What the demonstration showed

| Intervention | Observed outcome |
| --- | --- |
| Initial checkout | Recorded risk acceptance was `SUPPORTED_UNDER_POLICY`. All required controls had scoped evidence at cutoff 2. |
| Checkout control failure | At cutoff 3, the control evidence changed and made one mandatory assumption ineffective. Only checkout was reassessed, with `REVIEW_REQUIRED` and `POTENTIAL_EXPOSURE`. Payments remained supported. The complete visible D001 inventory, its claims and its referenced evidence had the same digest. |
| Internal processor | Version applicability was already supported. Its decision abstained until a sourced relationship to critical payment data arrived. It then required review because its control was ineffective. |
| Apparent and material conflicts | Different configuration scopes remained distinct. Opposed same-scope supplier statements from separately attributed families yielded `CONFLICTING_EVIDENCE`. |
| Negative and temporal controls | Duplicate delivery returned the original commit. An unrelated change reevaluated zero decisions. An independent remaining test preserved support. Missing or stale inputs abstained, a configuration-only claim did not establish effectiveness, and the expired decision required review in PREVENT. Historical playback reproduced the original acceptance and proof. |

The modeled PREVENT checkout and payments scope began compliant under policy. The checkout control-removal proposal violated a simulated mandatory invariant, which produced an active guardrail with the affected asset, decision, source evidence, freshness and retirement criteria. A configuration-only standby assertion left the restriction active. A later scoped standby test made the same simulation pass and retired the restriction. Withdrawing that test reactivated the guardrail. At the review deadline it moved to `HELD_FOR_REVIEW`. Earlier immutable guardrail versions remained available. The unrelated reporting change passed in the declared scope. The unsupported configuration and out-of-catalog proposal abstained. [Decision demo](../../domains/cybersecurity/veritas/demo-results.json) · [PREVENT history and results](../../domains/cybersecurity/veritas/prevent/results.json)

## Verification and architecture

The VERITAS branch starts at D001 `c52b107` above PLASTICITY `9cc5e91`. The available branches contained no later released HOMEOSTASIS milestone. The clean D001 offline baseline reproduced 392 passing tests and the 25 existing schemas. VERITAS adds a pinned, additive 36-class ontology with 89 predicates and 71 cardinality constraints and four additional positive rule clauses, with evidence eligibility, conjunction, source conflict and temporal review implemented above the existing core. PLASTICITY's existing experiment suites ran unchanged. The reviewed additive ontology is a domain release, and no adaptive candidate was activated. [Rule specification](../../domains/cybersecurity/veritas/RULES.md) · [Generated diagram](../../domains/cybersecurity/veritas/ontology.svg)

The offline suite completed with **410 passed in 28.64 seconds**, zero failures and zero skips. Ruff lint and format, mypy across 77 source files, pip dependency checks and all 25 published schema checks passed. The core demo reports matched the pre-D001 evidence after excluding timing. D001's 16 checks passed. CORTEX validated the extended adapter with zero diagnostics. An independent Draft 2020-12 validator checked 38 adapter, event, rule, operation, catalog, gate and guardrail instances. The VERITAS/D003 demo passed **16/16** checks and PREVENT passed **7/7**. Both local gate examples ran with the expected block and pass exit codes. [Integration contract](../../domains/cybersecurity/veritas/INTEGRATION.md)

## Comparative evaluation

| Decision metric | Severity-only | Full recomputation | Incremental |
| --- | ---: | ---: | ---: |
| Correct decisions | 13/27 | 27/27 | 27/27 |
| Correct exposure outcomes | 14/27 | 27/27 | 27/27 |
| Correct abstentions | 0/5 | 5/5 | 5/5 |
| Incorrectly invalidated valid exceptions | 9 | 0 | 0 |
| Incorrectly retained exceptions | 0 | 0 | 0 |
| Unrelated decision preserved after the primary event | 0/1 | 1/1 | 1/1 |
| Historical decisions reconstructed | Not available | 3/3 | 3/3 |
| Traceable evidence complete for checked records | 0/27 | 27/27 | 27/27 |

The severity comparator applies a synthetic high-priority threshold to the unchanged finding after each event. Full and incremental modes used equivalent inputs and policies and agreed on structured results. PREVENT's fixed-rule comparator used already verified inputs. All three PREVENT methods matched **24/24** independent development labels, flagged **9/9** policy violations, missed zero and blocked **0/7** expected legitimate changes. The retirement intervention matched the independent expected lifecycle. The full and incremental PREVENT views agreed on guardrail versions and provided complete checked evidence in **10/10** emitted invariant evaluations. The fixed-rule comparator reported gate statuses without proof payloads.

Both benchmarking commands recorded two discarded warm-ups and eight samples per method on Python 3.12.3 under Linux x86-64.

| Timed path | p50 ms | p95 ms |
| --- | ---: | ---: |
| D002 severity-only event intake and decision | 93.425 | 120.199 |
| D002 same-policy full recomputation after event intake | 264.061 | 300.213 |
| D002 dependency reassessment after event intake | 385.864 | 400.045 |
| PREVENT read-only proposal gate | 137.834 | 172.765 |
| PREVENT fixed rule with already verified inputs | 0.009 | 0.011 |
| PREVENT guardrail update with full recomputation | 269.735 | 271.223 |
| PREVENT dependency-driven guardrail update | 367.897 | 440.973 |

Each machine-readable result has p50/p95, raw samples, cutoff scopes and timing boundaries. The proposal gate includes frozen snapshot preparation. The fixed-rule PREVENT timing uses preverified inputs and has narrower scope. Incremental processing reassessed fewer decisions but did not outperform full recomputation on this small fixture. Existing ledger replay and validation remain in the measured path. The optional LLM-assisted system was unmeasured. [Decision comparison](../../domains/cybersecurity/veritas/comparison.json) · [PREVENT timings](../../domains/cybersecurity/veritas/prevent/timings.json)

These cases are public synthetic development checks. Independent evaluation remains with the designated evaluator. The implemented scope is evidence-qualified defensive change review. Source authority verification, real enterprise inventory, general network reachability and comprehensive runtime exposure coverage require separate integration and evidence.
