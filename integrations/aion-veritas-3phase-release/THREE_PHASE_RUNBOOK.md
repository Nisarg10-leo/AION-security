# AION VERITAS · Three-phase submission

The three-phase Command Center is available at [http://localhost:8000/](http://localhost:8000/). The engine remains pinned to `ad9f36e`. The UI and application-level ontology are in the integration workspace.

## Launch

Extract the submission on Linux or WSL with Python 3.12. From its root, verify the archive manifest, install the bundled locked wheels, and start the new Command Center.

```bash
sha256sum -c SHA256SUMS
./bootstrap.sh
./start-veritas.sh
```

The demonstration starts with no Gemini credentials and no Neo4j process. Neo4j status then reads **graph offline**. Core guardrails, simulation and counterfactuals remain available. Press **Reset T1** to return to the supported snapshot and clear presentation results. The earlier Command Center remains available via `./start.sh` on port 8765.

### Enable the local Neo4j projection

Use the supplied Linux graph provisioner and Java 21. It downloads and verifies Neo4j Community 5.26.35 or accepts a local tarball as its first argument. If the existing integration database already owns port 17687, use its existing trusted local environment file rather than starting a second database on that port.

```bash
./scripts/provision-graph.sh
source environment.sh
source .local-graph/env
.venv/bin/python -m graph.load_neo4j
./start-veritas.sh
```

The explicit refresh writes only the SHACL-validated inventory snapshot. The HTTP application performs bounded reads. `graph/queries.cypher` provides scoped queries suitable for `PROFILE`. Inventory, version matches and advisory revisions are scoped separately from the existing Core decision projections.

### Enable the optional proposal provider

Set `GEMINI_API_KEY` in the launch environment. Optionally set `GEMINI_MODEL` to a model available for the key. The provider sends only the advisory identifier and public curated summary. It requests a defensive evidence action and a verbatim excerpt. Connection failure, unavailable model or malformed provider output falls back to the offline proposal path. All candidates stay in a separate quarantine result and have no graph write handle. The benchmark used the offline path.

## Phase boundaries

1. **Inventory and projection.** `phase1/ingest_repo.py` reads exact PyPI pins or CycloneDX JSON PyPI PURLs and a declared topology. `phase1/scan_sbom.py` checks SHA-256 and matches only supplied versions. `ontology/` supplies application RDF and SHACL classes for advisory intelligence, review queue, provenance, topology and decision references. SHACL conformance covers structure and known identifiers. The package never installs the demo dependencies.
2. **Quarantine.** `phase2/gemini_proposer.py` caches optional defensive interpretations by advisory, snapshot and model. `phase2/quarantine_gate.py` checks SHACL references, declared direct review reachability, the synthetic review-control flag, freshness, and an exact source excerpt. Its strongest outcome is review required. The control flag describes the proposal workflow.
3. **Decision assurance.** `phase3/` delegates to the existing Core. The WAF button is a presentation control for an isolated synthetic shared checkout-boundary test. DEC aliases point to existing Core decisions. The current decision pack independently exercises guardrail retirement and reactivation. OPT-D is a presentation alias for the known full-remediation option, with a supplied synthetic estimate of 220 units and 30 minutes. The Ivanti screen is an administrative patch-review comparison of co-disclosed advisory IDs and synthetic patch evidence.

The scoped review and the control-change simulation are distinct demonstrations. The fixture has no exploit execution, reachability search for attack planning, inferred exploit prerequisites or discovered exploit chains. Modeled policy status applies only to the supplied evidence and assumptions.

### Optional scoped online scan

The online path is explicit and can send only the requested public package names and versions. NVD lookup visits only CVEs returned by OSV for those exact packages. Neither path downloads a catalogue dump or writes the authoritative graph. The shipped benchmark uses the pinned offline snapshot.

```bash
source environment.sh
.venv/bin/python -m phase1.scan_sbom --manifest data/demo_repo/requirements.txt
.venv/bin/python -m phase1.scan_sbom --online-osv --nvd-matched-only
```

For a different deployed inventory, supply a resolved `--manifest` and matching `--topology`. Non-PyPI CycloneDX components and ranges are outside this scanner's coverage. The demonstration snapshot records four selected advisories. It is not an exhaustive vulnerability inventory.

## Reproduce evaluation

With the app running, evaluate one warm-up plus three requests per operation. `NOT_RUN` for graph parity means that no live Neo4j projection was available. Browser smoke tests use local Chromium and Python `websockets` for DevTools.

```bash
source environment.sh
.venv/bin/python -m pytest -q tests
.venv/bin/python scripts/evaluate_three_phase.py
python3 scripts/browser_three_phase.py /path/to/chromium
```

- [Requests CVE and fixed version](https://github.com/advisories/GHSA-j8r2-6x86-q33q)
- [Pillow security release notes](https://pillow.readthedocs.io/en/stable/releasenotes/10.0.0.html#security)
- [CISA advisory for the January 2024 disclosure](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-060b)
- [Gemini generateContent reference](https://ai.google.dev/api/generate-content) and [OSV query API](https://google.github.io/osv.dev/post-v1-query/)
