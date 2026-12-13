# AION research specification

## Hypotheses

**Primary.** Providing a fixed AI agent with governed, evolving semantic knowledge improves performance on tasks requiring new conceptual representations while preserving previously established reasoning accuracy.

**Null.** Governed ontology evolution provides no measurable improvement over fixed-ontology or naive-evolution alternatives under comparable conditions.

Before the held-out run, pre-register the adaptation accuracy comparison, a minimum practically meaningful improvement, a noninferiority margin for established reasoning accuracy, and the analysis and stopping rules. Support for the primary hypothesis requires both an adaptation improvement and preservation of established accuracy under those pre-registered criteria. Decide sample size from public development variance and the proposed margins.

## Planned arms

| Arm | Condition |
| --- | --- |
| B0 | Standalone LLM with common task inputs. |
| B1 | LLM with conventional vector retrieval over the eligible corpus. |
| B2 | LLM with an ontology and knowledge graph frozen at the initial snapshot. |
| B3 | LLM with a knowledge graph that receives updates while its ontology stays fixed. |
| B4 | LLM-driven ontology evolution without AION's additional governance mechanisms. Retain the same safety and execution boundaries across arms. |
| A1 | AION governed semantic evolution. |
| Deterministic comparator | Where appropriate, use fixed rules and filters over a flat evidence table with the same snapshot and source identifiers. Compare to the graph conditions to isolate benefits attributable to the graph. |

Use the same fixed model version, prompt and tools where the arm permits, eligible corpus, source cutoffs, tasks, evidence visibility rules, token budgets, decoding settings and evaluation conditions. The declared retrieval and update mechanism determines which eligible records each arm can actually retrieve. Record any arm-specific prompt or tool delta. If testing direct access to raw excerpts, pre-register that as a separate matched-input condition. Record run order, seeds or replicate identifiers, model and adapter versions, source and ontology digests, task IDs, fixed budgets, update times, failures and resource use.

Use a baseline snapshot and later snapshots with independently annotated novel representations, amendments, conflicting reports and source withdrawals. Include matched established competency questions before and after updates, new-concept tasks, tasks requiring several premises, and questions that should elicit abstention. In the adaptation segment, permit selection using only eligible development evidence. On the held-out segment, freeze proposal selection and configuration before the independent evaluation team applies its sealed answer key. Never use held-out results to select mutations, tune scoring or change runs.

Score paired task outcomes by arm and strata. Report uncertainty, coverage, sample counts and cost with point estimates. Use paired confidence intervals or a pre-registered equivalent that accounts for clustering by source or task template. Pre-register handling of timeouts, invalid output, exclusions, repeated seeds and multiple baseline comparisons. Distinguish abstention, answer omissions and infrastructure failures when reporting coverage.

## Metrics

| Metric | Proposed measurement |
| --- | --- |
| Factual accuracy | Correct answers divided by tasks with a known answer. Report answered-only accuracy and total coverage alongside it. |
| Multi-hop reasoning accuracy | Correct final answers with every required premise and link supported, divided by independently labeled multi-hop tasks. |
| Appropriate abstention | Correct abstentions divided by tasks with insufficient or irreconcilable eligible evidence. Report false abstentions on answerable tasks separately. |
| Unsupported assertion rate | Verifiable emitted assertions without entailing eligible evidence divided by all verifiable assertions emitted. |
| Gap detection precision and recall | Precision over proposed correct gap events and recall against independently labeled gap events. Match by snapshot, task and canonical concept identity under a fixed adjudication rubric. |
| Ontology extension precision | Correct, necessary additions divided by all accepted additions, adjudicated against the concept definitions and competency cases. Record proposals that were rejected separately. |
| Regression on established competency questions | Paired change from before to after updates and the count of previously correct items that become incorrect. |
| Provenance completeness | Citable outputs with required valid claim, evidence and source snapshot identifiers divided by all outputs requiring citations. |
| Retraction correctness | Affected conclusions withdrawn for labeled retraction events, divided by expected withdrawals. Also report unaffected conclusions incorrectly withdrawn. |
| Latency and computational cost | Median and 95th-percentile end-to-end latency, input and output token counts, and compute or billed cost with units. Record update-time costs separately. |

GENESIS provides engineering correctness checks using two synthetic vocabularies. It does not run the research arms, evaluate held-out data, or establish a result for either hypothesis.
