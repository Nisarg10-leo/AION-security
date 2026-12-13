# Person 6 · Independent evaluation handoff

The approved policy and modeled mutation catalog are under `../common/source/domains/cybersecurity/veritas/RULES.md` and `prevent/catalog.json`. The case environment is a synthetic payment institution. Use exact source identities, release/configuration, time/cutoffs, explicit fresh independent test evidence and conjunctive mandatory assumptions. Guardrail retirement requires supported conditional re-evaluation. Policy outcomes quantify the declared model and evidence. A modeled exposure or satisfied policy alone gives no result about actual exploitation.

From `common/source`, run:

```bash
python -m aion.domains.cybersecurity
python -m aion.domains.veritas demo
python -m aion.domains.veritas evaluate
python -m aion.domains.veritas.prevent_demo demo
python -m aion.domains.veritas.prevent_demo evaluate
```

VERITAS compares severity-only, same-policy full recomputation and incremental reassessment. Its published comparison leaves LLM overhead unmeasured. PREVENT compares a fixed-rule gate with already verified inputs against full and incremental tracked evaluation. Its `expected.json` and VERITAS `development-expectations.json` are public development cases. Measure the same accepted evidence events in randomized/separately scheduled runs on frozen CPU and dependency configurations. Report ingest-to-final-output p50/p95, sample count, warmups, dataset size, cutoff, exact policies and raw samples. Keep preverified baseline timing distinct from a full pipeline. Use the supplied typed response schemas, evidence fields and invariant history for scoring.

**Acceptance artifact** Supply an independently authored and privately scored holdout, categorized correctness and abstention, proof completeness, false guardrail activation and retirement, and measured performance results. Keep holdout keys separate. The independent benchmark is **PENDING**.

## Local public-case reproduction

On 2026-12-13, the supplied public D001, VERITAS and PREVENT evaluation commands and the published scaling protocol were rerun on macOS 26.2, arm64, Python 3.12.4. D001 scored 15/16 because the cross-domain comparison includes Python version metadata (the pinned outputs say 3.12.3); all four underlying domain experiment runners passed and had no other structural differences, as recorded in this [parity diagnostic](../../../verification/team-completion/d001-cross-domain-parity.json). Full and dependency-reassessment outputs matched on the public VERITAS cases, and the PREVENT public outcomes and local measurements were recorded. Scaling matched through 58 decisions and reproduced the documented fact/event limits above that size. Raw outputs and the integration summary are in [D001 results](../../../verification/team-completion/d001-public-results/d001-experiments.json), [P6 VERITAS evaluation](../../../verification/team-completion/veritas-public-evaluate.json), [P6 PREVENT evaluation](../../../verification/team-completion/prevent-public-evaluate.json), [P6 scaling](../../../verification/team-completion/p6-scaling-macos.json), and the [integration report](../../../INTEGRATION_REPORT.md). This does not substitute for the independent private holdout; its labels and answer key were not present in the supplied release.

## Scaling investigation

Use the bundled [performance report](../common/PERFORMANCE.md) and [raw runs](../common/scaling-results.json). From the extracted archive's `common/source`, use the pinned Python environment and execute `PYTHONPATH="$PWD/src" python ../../person-6/scaling.py --sizes 10 50 58 59 100 250 500 1000 --warmups 2 --samples 5 --out /tmp/aion-d004a-scale.json`. The full run includes repeated fresh verified setups and separate cProfile runs for admitted cases. Bounds are reported explicitly for rejected configurations.
