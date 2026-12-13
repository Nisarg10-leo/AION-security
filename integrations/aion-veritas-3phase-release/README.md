# AION VERITAS · Three-phase demo

Run `./bootstrap.sh` and `./start-veritas.sh` to open the [three-phase Command Center](http://localhost:8000/). [Launch and architecture](THREE_PHASE_RUNBOOK.md) · [Measured results](THREE_PHASE_EVALUATION.md)

# AION Unified Command Center

A local security-assurance application assembled from the frozen AION engine and the supplied P2–P5 contributions. Core `ad9f36e` makes the decisions. The browser can follow a reviewed synthetic assertion through proof, a proposed change, guardrail retirement and withdrawal, and a constrained defensive portfolio.

```bash
./bootstrap.sh
./start.sh
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/). The recorded fallback is [web/offline.html](web/offline.html). For live graph reads, provision the local Neo4j service as described in the [runbook](RUNBOOK.md).

The **Repository assessment** view accepts a public GitHub repository URL, inventories common source languages, reviews a bounded sample of source/configuration files with explainable heuristic signals, parses supported SBOM and lockfile occurrences, checks exact PyPI/npm versions against live OSV records, and stores the ontology-validated result in Neo4j. CycloneDX CBOM cryptographic assets appear as a sanitized inventory without a safety verdict. The optional local LLM returns review-only remediation suggestions with a rationale; OSV supplies any fixed-version candidates, and AION changes no repository files. See [repository assessment input and output](docs/REPOSITORY_ASSESSMENT.md) and the [suggestion response schema](schemas/repository-remediation-suggestion.v1.json).

The web workspace includes local sign-in, profile management, account-scoped analysis history, and optional GitHub OAuth for loading public repositories. Configure GitHub OAuth and review local database behavior in [Account setup](docs/ACCOUNT_SETUP.md). No GitHub access token or password is stored in readable form.

| Component | Contribution |
| --- | --- |
| P1 | Frozen temporal ledger, rules, acceptance tests, wire contracts, fixture scenarios and recorded presentation |
| P2 | Source-grounded CORTEX data batches, separate MNEMOSYNE transactions, provenance, version interpretation and license metadata |
| P3 | Neo4j loaders, bounded reads, historical projections, proof and guardrail queries |
| P4 | Deterministic ten-stage intent resolver, audited context, contracts and public development data |
| P5 | Deterministic dispatcher and accepted-event controller, plus the local account, GitHub repository and analysis-history interface. |
| Unification | Loopback transport, bounded runtime bridge, account-scoped SQLite history, additive accepted SENTINEL projection and Neo4j-backed assessment graph |

See [integration results](INTEGRATION_REPORT.md), [input inventory](INTEGRATION_INVENTORY.md), [compatibility](COMPATIBILITY_MATRIX.md), [demo script](DEMO_SCRIPT.md), [acceptance record](VALIDATION.json) and [judge evidence](JUDGE_EVIDENCE.md).
