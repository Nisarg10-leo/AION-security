# Milestone 003 completion report

## Starting state and audit

The worktree started clean on local `main` at `92ca502` with no configured remote. Verification used Ubuntu 24.04.3 LTS under WSL2, Linux x86_64, Python 3.12.3, pip 24.0 and Git 2.43.0. The existing dependency lock supplied Pydantic 2.14.4, RDFLib 7.6.0 and pytest 8.4.2. The implementation added no dependencies.

The offline MNEMOSYNE baseline reproduced 275 passed in 4.14 seconds with zero failures or skips, plus successful M001–M009, C001–C006 and GENESIS demos. The audit inspected cutoff isolation, interval boundaries, independent source preservation, read immutability, event authority, rejections and compatibility. It confirmed a normal-ingestion versus replay mismatch: compressed request bytes that expanded beyond the canonical limit could be committed and then rejected by replay. Both paths now enforce the same canonical request limit. Negative regressions cover both domains. [MNEMOSYNE audit](003-mnemosyne-audit.md)

## Architecture and implemented functionality

SYNAPSE approves versioned, range-restricted finite positive rules against one exact ontology. It evaluates typed variables, bounded conjunctive premises, literal constants and single heads over eligible committed assertions. Independent justifications, typed bindings, rules and original evidence are explicit. Proof annotations distinguish grounded rank-decreasing alternatives and cyclic dependency edges. Directed cycles with no eligible grounding lose all dependent support.

The reference evaluator computes whole-program synchronous rounds. The maintenance path schedules rules in affected predicate components and reuses unaffected components. Withdrawals, source corrections, scoped supersession, status changes and a newly pinned rule version flow through the same validation and rebuilding boundary. A later valid assertion can restore the same conclusion ID with a new derivation. The session distinguishes stale and incomplete views and publishes completed projections atomically. Earlier proofs remain reconstructable from their event prefix and program pin.

The supported fragment omits negation, unrestricted aggregation, existential heads, functions, arbitrary code or query execution, probabilities, and a general theorem prover. Knowledge-only views qualify applicability. Point queries obey the selected valid-time scope. [Architecture](../architecture/synapse.md) · [Formal fragment](../architecture/synapse-fragment.md) · [Proof model](../architecture/synapse-proofs.md) · [Historical reasoning](../architecture/synapse-history.md)

## Exact verification

The listed project checks ran offline in a network-isolated namespace.

| Command or check | Observed result |
| --- | --- |
| `python -m pytest -q -r s` | **322 passed in 5.57s**, zero failures and skips. |
| `python -m ruff check .` | All checks passed with Ruff 0.17.7. |
| `python -m ruff format --check .` | 107 files already formatted. |
| `python -m mypy` | No issues in 44 source files using mypy 1.20.2. |
| `python -m pip check` | No broken requirements found. |
| `python -m aion.schemas --check` | Nine v1, four v2, five v3 and three v4 schemas verified. |
| Independent draft 2020-12 check with jsonschema 4.10.3 | All 21 schemas and sample instances validated. |
| GENESIS, CORTEX and MNEMOSYNE commands | Both GENESIS demos and all C001–C006 and M001–M009 outcomes matched expectations. |

A second SYNAPSE execution with Python hash seed 1433 reproduced the experiment report after excluding elapsed times. Generated finite rule graphs used seeds 19, 73 and 211, both vocabularies, four states per run, and a separate reachability check in addition to reference and maintenance equality.

## S001–S011 observed results

Run `python -m aion synapse-experiments`. All eleven checks matched their expected outcomes in each domain. The report includes exact input, program and snapshot fingerprints and per-domain elapsed times. The elapsed columns below are local observations in seconds.

| ID | Observed result in both vocabularies | Library | Garden |
| --- | --- | ---: | ---: |
| S001 | Two decisions with qualified support. The chosen proof completed and cited two source identities. | 0.011850 | 0.015986 |
| S002 | Withdrawing the required flag invalidated two primary conjunctive justifications. The old maintained result was stale until refresh. | 0.017485 | 0.013470 |
| S003 | The backup path kept one decision supported. One independent predicate component was reused. | 0.000232 | 0.000233 |
| S004 | Removing the last ground left zero supported decisions and zero supported followups. Both prior followups became unsupported. | 0.009857 | 0.009135 |
| S005 | Supported provenance had recorded cyclic edges. No circular edges sustained support after withdrawal. | 0.000141 | 0.000132 |
| S006 | New source support restored the same decision ID and one dependent followup. | 0.011049 | 0.011008 |
| S007 | Retroactive correction appeared only at the later cutoff. Earlier proof and independent current projection stayed reproducible. | 0.043461 | 0.037253 |
| S008 | The new pin disabled the backup rule and invalidated its support. The earlier pin still reconstructed the original proofs. | 0.013730 | 0.013944 |
| S009 | All seven reference and maintenance comparisons per domain agreed on bases, supported conclusions and normalized justifications. | 0.000001 | 0.000001 |
| S010 | Replayed event histories produced the same earliest pinned reasoning views. | 0.012860 | 0.015746 |
| S011 | The fact cap returned an incomplete view with zero partial conclusions or justifications. A bounded explanation was explicitly truncated. Refresh recovered. | 0.014903 | 0.010294 |

S009 duration covers reporting comparisons already performed during the timed interventions. It is not an oracle benchmark. The shared matcher and normalizer mean equality detects scheduling and maintenance errors directly but cannot alone rule out all shared semantic defects. Test coverage adds typed negative cases and independent generated reachability expectations. [Recorded experiment JSON](../../experiments/results/synapse-003.json) · [Protocol](../../experiments/protocols/synapse.md)

## Integration and limitations

V4 adds opt-in rule-set, reasoning-view and explanation schemas with validated examples. V1–V3 schemas and examples are byte-identical. Integration examples describe inputs and output for ontology, graph, context, applied agent and independent evaluation workstreams. The normal repository demo command exited 0 and emitted expected and observed results for both domains. [Team handoff](../../TEAM_INTEGRATION.md) · [Interchange examples](../contracts/synapse-adapter.md)

Rules and authorization are process-local. An authorized replay still depends on trusted rule material and authentic event transfer. Approval dates are outside the temporal registry, so historical support is always labeled as reconstruction under an explicit pin. Source identity, structural admission and positive derivability provide no empirical confidence, authenticity or semantic entailment. No speedup, downstream LLM benefit or novelty was established. Performance on dense joins and large, near-limit proof graphs remains an open measurement question.

For PLASTICITY, define how validated gap proposals refer to typed rule and ontology dependencies. Require candidate evaluation against frozen historical contexts and fast regression checks on supported and unsupported proof graphs. Scope approval and activation as separate, explicit governance steps. Include control cases where extensions should leave the proof graph unchanged.
