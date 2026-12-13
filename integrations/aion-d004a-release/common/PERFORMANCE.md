# D004-A scaling investigation

This benchmark compares the released VERITAS reference path with its maintained path. It uses a shared immutable synthetic package, deployment and asset inventory, with separate assessment, control, invariant, decision and source records for each synthetic decision. A localized event retracts one control verdict. A broad event retracts all verdicts. The independent expected relation is exact: only the withdrawn scopes move to insufficient evidence.

Every measured pair agreed on structured decisions and the set of supported proof conclusion IDs. Each timing includes the authorized event commit through the completed decision view. Warm-ups start from freshly replayed, validated identical logs and a prepared prior view. Setup is outside the timed interval. Full-first and incremental-first trial order alternates.

| Decisions | Update | Changed | Entities / visible claims before | Samples per path | Full p50 / p95 ms | Incremental p50 / p95 ms |
| ---: | --- | ---: | --- | ---: | ---: | ---: |
| 10 | localized | 1 | 90 / 430 | 5 | 478.25 / 488.09 | 619.79 / 641.33 |
| 10 | broad | 10 | 90 / 430 | 5 | 502.07 / 540.17 | 620.44 / 660.12 |
| 50 | localized | 1 | 290 / 1670 | 5 | 5,878.35 / 5,892.13 | 6,836.06 / 7,301.45 |
| 50 | broad | 50 | 290 / 1670 | 5 | 5,676.29 / 5,931.91 | 6,884.15 / 6,984.50 |
| 58 | localized | 1 | 330 / 1918 | 5 | 7,889.62 / 7,909.82 | 9,292.18 / 9,983.78 |
| 58 | broad | 58 | 330 / 1918 | 5 | 7,626.09 / 7,815.07 | 9,111.75 / 9,495.54 |

## Released limits

Cases past approved capacity have no latency samples.

| Decisions | Admission or inference result |
| ---: | --- |
| 59 | Ground-fact budget exceeded. 1,949 distinct input facts. |
| 100 | Ground-fact budget exceeded. 3,220 distinct input facts. |
| 250 | A live admission attempt returned `CORTEX rejected: input_limit` at the reference-corpus budget. The 9,421 required events also exceed the 4,096-event ledger cap. |
| 500 | Preflight exceeded the 4,096-event ledger cap. 18,671 initial events required. |
| 1000 | Preflight exceeded the 4,096-event ledger cap. 37,171 initial events required. |

**Measured capacity for this fixture shape** 58 decisions completed with the original pins and limits. Both paths returned `EVALUATION_INCOMPLETE` at 59 decisions under the 2,048-ground-fact limit. This capacity is specific to the fixture shape.

## Why incremental was slower

One separate cProfile sample for the 50-decision localized update shows where time was spent. Inclusive times overlap and are separate from the latency samples. Call totals include the profiled functions in that category.

| Profiled stage | Full calls / inclusive ms | Incremental calls / inclusive ms |
| --- | ---: | ---: |
| CORTEX admission validation | 1 / 218.0 | 1 / 356.2 |
| MNEMOSYNE snapshot construction | 1 / 1,099.1 | 2 / 2,412.2 |
| SYNAPSE rule-input preparation | 1 / 71.7 | 1 / 73.7 |
| D001 domain validation | 1 / 2.1 | 1 / 2.1 |
| Evidence/dependency indexing | 1 / 32.6 | 52 / 5,984.2 |
| Inference closure and proof normalization | 2 / 291.6 | 2 / 0.4 |

The maintained path reevaluated 1 decision and reused 48 SYNAPSE predicate components. The reference path reevaluated 50 decisions. Maintenance obtains one current knowledge snapshot to refresh proofs and a second pinned snapshot to validate and build the application frame. The reference path constructs one. The maintained path also computes evidence-dependency signatures across all decisions to identify the subset to reevaluate. Proof reuse saves inference work, while the extra snapshot and dependency discovery add costs in this workload.

## Reproduce

Python 3.12.3 on AMD Ryzen 5 5600H with Radeon Graphics (12 logical CPUs). Dependencies include Pydantic 2.14.4, RDFLib 7.6.0 and packaging 26.4. Two paths ran in one process without external services. Each path and configuration used two discarded warm-ups and five measured samples. The median is p50. The nearest-rank p95 is the maximum of five observations and is a descriptive estimate.

From the extracted archive run the following from `common/source`.

```bash
PYTHONPATH="$PWD/src" python ../../person-6/scaling.py --sizes 10 50 58 59 100 250 500 1000 --warmups 2 --samples 5 --out /tmp/aion-scaling.json
```

[Raw samples, profile calls, scope sizes and outcomes](scaling-results.json)
