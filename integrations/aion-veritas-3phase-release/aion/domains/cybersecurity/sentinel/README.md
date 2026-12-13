# AION SENTINEL · D004-C

SENTINEL adds reviewed defensive evidence admission and a local Command Center over released NEXUS, PREVENT and COUNTERFACTUAL. It uses one synthetic payment environment with two separately declared same-scope compositions.

![SENTINEL architecture](architecture.svg)

## Run the release

Use CPython 3.12 or newer from the AION repo root. After dependency installation, the demo and tests can run offline. This release was verified with Python 3.12.3, Pydantic 2.14.4 and RDFLib 7.6.0.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,cybersecurity]'
python -m pytest -q
ruff check .
mypy
python -m aion.domains.nexus demo
python -m aion.domains.sentinel demo --out ./sentinel-demo
python -m aion.domains.sentinel request ./sentinel-demo/command-center/block.request.json
```

For a preinstalled environment with a different editable checkout, set `PYTHONPATH="$PWD/src"`. The default adapters live at `domains/cybersecurity/{nexus,sentinel}`. Override them with `--nexus` and `--adapter` before the subcommand.

## One recorded workflow

1. At cutoff **4**, both main findings and their joint requirement are supported in the checkout deployment, normal payment mode and critical payment data asset scope. Shared control evidence satisfies the modeled policy. Hypothetical removal of that protection is blocked and generates a guardrail.
2. At cutoff **5**, the independent bulletin is present. Candidate outputs remain untrusted. The gate checks type, scope, exact source bytes and temporal eligibility. At cutoff **6**, a separately pinned and authorized interpretation commits a NEXUS witness. The second composition acquires a supported proof.
3. At cutoff **7**, one authorized withdrawal transaction removes source eligibility and the dependent witness disposition. Reassessment removes current support. Cutoff 6 still explains the proof, and the unrelated payment-processor decision is unchanged.
4. At cutoff **10**, missing combined evidence holds the guardrail for review. At cutoff **14**, both standby attestations qualify and the same proposed change passes. This retires the guardrail. Withdrawal at cutoff **15** reactivates it.
5. At cutoff **16**, COUNTERFACTUAL evaluates the released defensive options under the supplied business constraints. It selects the synthetic 250-unit pair with 25 minutes of parallel downtime.

`scenario-manifest.json` binds event IDs, cutoffs, vocabularies, review and data hashes, and allowed option IDs. `guardrail-evidence.json` carries the actual before and isolated hypothetical assessments and guardrail versions. `composition-timeline.json`, `admission-audit.json`, `portfolio.json` and `EventLog.json` retain supporting detail. `results.json` records the semantic checks and actual comparisons.

## Implemented capability inventory

| Area | Implemented |
| --- | --- |
| Candidate provenance | Strict envelope, content-derived candidate ID, independently attributed revision and exact UTF-8 byte-span verification |
| Scoped review | One typed confirmation of an existing shared defensive condition, active source eligibility marker, ten-day half-open evidence window, approved interpretation hash and separate reviewer capability |
| Source lifecycle | Append-only admitted witness, expiry, authorized atomic withdrawal of source marker and dependent disposition, archived proof reconstruction |
| Evidence-backed composition | Existing NX01–NX04 rules for two distinct findings in the same declared deployment, configuration, asset and time scope |
| Prevention and optimization | Isolated allowlisted simulations, conditional guardrail history, modeled policy outcomes and budgeted alternatives |
| Integration | Read-only local Command Center, validated graph projection, and synthetic evaluator package |

## Limits

- The public fixture has one candidate predicate and one separately reviewed interpretation. An exact passage establishes byte integrity against the attributed snapshot. Meaning requires review. Source identity is synthetic.
- The full-history response embeds both scoped evaluations for each guardrail version. The local demonstration returns its bounded history in a single response.
- The fixture has one managed writer for source bindings. Withdraw through the service so the source marker and dependent dispositions retract together. The gate checks for an observed successor and requires review of any revised source. The quarantine queue is process-local; the demo exports its audit history. Trusted accepted receipts and history survive replay.
- Live-model inference and independent holdout evaluation were outside the release run. Person 3 owns actual Neo4j loading, row parity and `PROFILE`. Person 6 owns held-out evaluation. Cost and downtime are simulated values.
- NEXUS reasoning is bounded to declared same-scope two-finding compositions. HOMEOSTASIS and VELOCITY are deferred.

See the [baseline audit](FEASIBILITY.md), [judge evidence](JUDGE_EVIDENCE.md), [Neo4j supplement](handoff/NEO4J.md), [Command Center contract](handoff/COMMAND_CENTER.md) and [independent evaluation handoff](handoff/INDEPENDENT_EVALUATION.md).
