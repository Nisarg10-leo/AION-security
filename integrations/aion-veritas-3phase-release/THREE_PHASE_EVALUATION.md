# Three-phase evaluation

The live HTTP suite passed **15 of 15** checks with the Neo4j projection loaded. The frozen engine passed **432** tests, and the integration suite passed **20** tests. Chromium exercised the live inventory, control simulation, proposal gate, patch review, both mitigation budgets, and reset.

| Observed outcome | Result |
| --- | --- |
| Pinned inventory | Two PyPI version matches from four curated public advisory references. Neo4j matched both inventory rows. |
| Proposal disposition | Unknown advisory rejected; isolated service refused; the separate active review control refused. The supported source remained quarantined for review. |
| Synthetic control test | Zero new advisories; DEC-001 and DEC-002 moved to REVIEW_REQUIRED; DEC-003 stayed supported. PREVENT returned BLOCK_UNDER_MODELED_POLICY. |
| Guardrail lifecycle | Active → held → retired on verified standby evidence → active after withdrawal. |
| Remediation | OPT-D at 220 units and 30 modeled minutes. The cheap option's effect had insufficient evidence. A 2-minute limit returned NO_FEASIBLE_OPTION. |
| Ivanti | Four staged patch-review states. Both open advisories trigger a joint review; a single open advisory remains under individual review. |

## Measured latency

Medians in milliseconds from three measured calls after one warmup. Each endpoint has a different scope. HTTP includes round-trip and JSON decoding. The runtime column uses timing emitted by the operation when available.

| Operation | HTTP median | Runtime median |
| --- | ---: | ---: |
| control test | 3,546.10 | 3,522.28 |
| guardrails | 8,869.91 | 8,866.78 |
| initial | 328.27 | — |
| inventory | 23.32 | — |
| options 2 | 29.87 | 21.28 |
| options 30 | 32.21 | 22.68 |
| patch review | 1.77 | 0.01 |
| quarantine | 23.73 | — |

The expected sub-millisecond Core reevaluation was not observed. The control simulation's median runtime includes frozen Core construction and evaluation of isolated snapshots and was **3,522.28 ms** for this local fixture. This run used the offline proposal provider; live Gemini inference and online advisory lookups were outside the measured run.

Machine-readable samples and acceptance results are in [three-phase-results.json](verification/three-phase-results.json). The browser recording is in [three-phase-browser.json](verification/three-phase-browser.json).
