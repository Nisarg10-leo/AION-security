# VERITAS, COUNTERFACTUAL and PREVENT

AION reassesses recorded risk decisions and derives preventive restrictions for explicit proposed changes. Northstar Synthetic Bank, its software findings, assets, controls, costs and downtime are synthetic. The evaluated business scope is the declared checkout and payments cases. The processor case illustrates how an initially unverified dependency on critical payment data must remain unresolved until evidence arrives.

Run offline from the repository root with the Python 3.12 lock installed.

```bash
python -m aion validate-adapter domains/cybersecurity/veritas
python -m aion.domains.veritas demo
python -m aion.domains.veritas.prevent_demo demo
python -m aion.domains.veritas evaluate
python -m aion.domains.veritas.prevent_demo evaluate
```

Each run starts with a fresh in-memory ledger and commits the frozen transactions. Rerun the same command to reset. The demos return nonzero when a development check fails. To regenerate reviewed wire examples, pass `--build-fixtures` before `demo`. This explicitly rewrites the generated local files. To save a fresh report, specify `--out PATH` before the command. Generate the [compiled ontology diagram](ontology.svg) with `python -m aion.domains.veritas.diagram` and Graphviz.

## Local mock CI gate

```bash
python -m aion.domains.veritas.prevent_demo gate domains/cybersecurity/veritas/prevent/gate-before.request.json
python -m aion.domains.veritas.prevent_demo gate domains/cybersecurity/veritas/prevent/gate-after.request.json
```

The first request returns `BLOCK_UNDER_MODELED_POLICY` and exits 3. The second uses the same proposed change at the later verified cutoff and returns `PASS_UNDER_MODELED_POLICY` with exit 0. Review and insufficient evidence exit 4 and 5. The mock gate reads the authorized fixture log and proposes no infrastructure action.

## Artifacts

| Artifact | Use |
| --- | --- |
| [Ontology](ontology.ttl), [manifest](cortex-manifest.json), [rules](rules.json), [rule specification](RULES.md) | Reviewed additive CORTEX ontology, bounded cardinalities and pinned SYNAPSE rules |
| [Transaction fixtures](events/), [replay log](integration/EventLog.json), [demo results](demo-results.json) | Synthetic evidence, live proof/decision outputs, historical reconstruction and D003 alternatives |
| [Integration contract and examples](INTEGRATION.md) | Read-only decision, options and proposed-change APIs |
| [Approved PREVENT catalog](prevent/catalog.json), [guardrail schema](prevent/Guardrail.schema.json), [guardrail demo](prevent/results.json) | Catalog entries, scoped gate replies and historical versions |
| [VERITAS comparison](comparison.json), [PREVENT timing measurements](prevent/timings.json) | Public synthetic development performance and correctness measurements |

[VERITAS and PREVENT report](../../../docs/milestones/d002-veritas.md) · [COUNTERFACTUAL report](../../../docs/milestones/d003-counterfactual.md)
