# AION · Milestone 004 PLASTICITY

AION (Adaptive Intelligence & Ontological Networks) is a Knowledge Forge research project for defensive, evidence-backed vulnerability impact analysis. PLASTICITY detects reviewed representation gaps, generates additive ontology proposals and ranks isolated candidates against frozen source and reasoning checks.

## Run locally

From the repository root, use Python 3.12. The lock records the versions verified together on Linux x86_64.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-genesis.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m aion plasticity-experiments
python -m aion synapse-experiments
python -m aion mnemosyne-experiments
python -m aion temporal-query docs/contracts/examples-v3/EventLog.json docs/contracts/examples-v3/TemporalQuery.json
python -m aion cortex-experiments
python -m aion validate-adapter domains/fixtures/library/cortex
python -m aion validate-adapter domains/fixtures/garden/cortex
python -m aion.demo
python -m pytest -q -r s
python -m ruff check .
python -m ruff format --check .
python -m mypy
python -m aion.schemas --check
```

Dependency installation can use a local wheelhouse. On a compatible environment with package access, populate it with `python -m pip download --only-binary=:all: -r requirements-genesis.lock -d /path/to/wheels`. Install the lock in the offline environment with `python -m pip install --no-index --find-links /path/to/wheels -r requirements-genesis.lock`, then use the same editable install and verification commands. The tests and demo read local fixtures and require no services, credentials or network access.

## Repository guide

- [PLASTICITY architecture](docs/architecture/plasticity.md) covers semantic assessment, bounded generation, isolated reinterpretation and ranking.
- [PLASTICITY milestone report](docs/milestones/004-plasticity.md) records verification and results. [SYNAPSE audit](docs/milestones/004-synapse-audit.md)
- [Team integration](TEAM_INTEGRATION.md) identifies stable interfaces and validated examples.
- [SYNAPSE report](docs/milestones/003-synapse.md), [MNEMOSYNE report](docs/milestones/002-mnemosyne.md), [CORTEX report](docs/milestones/001-cortex.md) and [GENESIS report](docs/milestones/000-genesis.md) preserve earlier engineering work.
- [Research protocol](docs/research/protocol.md) covers planned downstream evaluation.

## Applied domain D001

The [defensive cybersecurity adapter](domains/cybersecurity/README.md) exercises v1–v5 over synthetic PyPI advisory and dependency evidence. Run `python -m aion.domains.cybersecurity --out /tmp/aion-d001` after installing the repository lock. [D001 report](docs/milestones/d001-cybersecurity.md)

## Decision assurance and preventive guardrails

The [VERITAS adapter](domains/cybersecurity/veritas/README.md) replays synthetic payment-system decisions, evaluates defensive options and derives conditional preventive guardrails. Its [integration contract](domains/cybersecurity/veritas/INTEGRATION.md) includes a read-only mock CI change gate with blocking and passing examples.
