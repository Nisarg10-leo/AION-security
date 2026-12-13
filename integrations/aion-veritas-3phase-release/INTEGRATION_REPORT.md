# AION UNIFICATION integration report

The live Command Center ran at [http://127.0.0.1:8765/](http://127.0.0.1:8765/). The source archive pins Core `ad9f36e`. The new integration code, HTTP transport, browser views and graph adapter live outside the preserved Core tree.

## Runtime and preserved boundaries

The browser submits a bounded request to the local application service. SENTINEL operations are translated into the existing `sentinel.1` envelope and forwarded through P5's dispatch port to the frozen runtime. The analyst panel uses the original ten-stage P4 resolver. Roles, policy and rule pins are checked against the paired D004-A runtime before dispatch. P5 forwards existing `dashboard.1` analytical and PREVENT operations, while Core validates evidence and determines verdicts. The browser carries an explicit accepted cutoff. A replay reads an existing transaction with the expected next commit ID.

P2's clock and data history were validated with the frozen CORTEX and MNEMOSYNE libraries in an independent store. Its original bundle carries 28 entities, 6 evidence records and 130 claims in D001 and 27 entities, 3 evidence records and 149 claims in VERITAS. The seven envelopes replayed to seven accepted sequences, preserving revision, withdrawal and unresolved facts in their own scope. The full normalized upstream dataset statistics are reported as pipeline evidence. The ZIP has no verifiable P2 commit metadata; its hash is the published pin for this integration.

Neo4j Community 5.26.35 loaded 14 original scopes with 14,021 nodes and 36,559 relationships, and seven additive SENTINEL scopes with 585 nodes and 969 relationships. Scope and count checks found no cross-scope edges. A second check matched every additive graph record key and relationship tuple to the frozen export. Person 3's live D004-B reader retrieved all 11 historical statuses with Core parity, and its cutoff-4 proof read returned 13 proof IDs and the active guardrail. A D004-A evidence lookup returned 22 rows. On-demand graph reads preserve the distinction between the Core verdict and the graph projection.

## Fresh verification

| Area | Fresh result |
| --- | --- |
| Core | 432 regression tests. NEXUS 15/15, SENTINEL 12/12. 52 byte-identical deterministic artifacts and 73 schema-validated JSON instances. |
| Team release compatibility | All 25 Core schemas matched. Eleven `dashboard.1` and four `nexus.1` responses matched. D004-A cutoff-5 Neo4j CSVs matched. |
| P2 | 34 tests and 357 schema instances. Both CORTEX batches validated and all seven ordered envelopes replayed. |
| P3 | 20 original workspace tests. Fourteen original and seven SENTINEL live loads, row/ID/scope parity, historical provenance and guardrail retrieval. One new bounded SENTINEL PROFILE capture. |
| P4 | 96 original tests, 57 of 57 public questions, 12 matching transcripts and seven validated wire examples. The attached audit's 12 adversarial probes are audit-reported. |
| P5 and integration | 10 integration tests at the original handoff. Exact next-event replay, changes with Core explanations, reset and error handling, scope constraints, ambiguity, and graph degradation. The checkout, payments and processor decisions reproduced their reported states. The account and UI layer added afterward is documented below. |
| Live workflow | 26 HTTP response steps matched on repetition after excluding durations. Chromium verified eight live views, reset and the independently loaded offline page. Actual screenshots are saved in `verification/screenshots/`. |

The integration added a fail-closed check for a compound decision selector where P4 had recognized only the first canonical identifier. It leaves the original resolver code and transcript intact. P2's first test attempt exposed a missing dependency. The fresh run passed with the now locked dependency set. Windows-specific graph configuration was replaced by loopback Linux provisioning around the original import/read tools.

## Repository source-review extension (2026-12-13)

A local extension now inventories common source languages and configuration files from a commit-pinned public GitHub tree, then reviews a deterministic sample of up to 80 text files and 8 MB total (256 KB/file). It emits generic review signals for potential embedded private-key markers, hard-coded credentials, disabled TLS verification, shell command boundaries, and dynamic evaluation. The matched source text and credential values are not retained, sent to the model, or written to Neo4j. Each signal is explicitly a human-review lead, not a confirmed vulnerability. Source snapshots and signals have ontology declarations and Neo4j mappings; the UI shows language coverage, sampled files, paths, line numbers, and reviewer guidance. With no supported dependency manifest, the result is partial and dependency exposure remains not assessed. Dependency parsing still covers the documented formats and exact PyPI/npm OSV queries.

Python and JavaScript syntax checks passed after this extension. The integration test suite, Neo4j round-trip for the new node types, and a new live source scan were not run; the earlier verification results above predate this extension.

## Repository SBOM/CBOM assessment update (2026-12-13)

The repository view now uses the supplied P2 parser for nested `requirements*.txt`, npm `package-lock.json`, SPDX JSON, and CycloneDX JSON. It retains occurrence-level direct/transitive relationships, queries exact PyPI/npm versions against live OSV, and records source commit/blob/content hashes. Repository graphs are checked against the application ontology, written to Neo4j under repository-specific labels, and returned by a graph read-back. CBOM inventory accepts CycloneDX `cryptographic-asset` entries and only stores allowlisted metadata; raw values, fingerprints, key material and certificate subject/issuer names are omitted. CBOM entries are inventory-only and are not sent to OSV or the local model.

The local Qwen3.5 2B Q4_K_M model is installed through Ollama. Repository assessments now return the versioned [review-only suggestion contract](schemas/repository-remediation-suggestion.v1.json): action category, OSV-reported candidate versions, advisory IDs, manifest paths, suggestion, rationale, review steps, and an explicit no-change flag. A live synthetic one-finding inference returned a model-authored item suggestion and rationale; the app accepted the item after checking every mentioned version against the current and OSV candidate versions. OSV remains authoritative for candidate versions, and the model cannot set assessment statuses, write to Neo4j, or alter files. The current local model and offline fallback remain in use; no larger model was downloaded with 7.6 GB free disk space and 8 GB total RAM.

### Verification performed for this update

- AION Core: 432 passed. Core Ruff and strict mypy checks passed.
- Integration app: 29 passed, including P2 parser coverage, CBOM sensitive-field filtering, ontology validation, and model-output filtering. The live one-finding model check produced one accepted suggestion item with its rationale and no file changes. Ruff, JavaScript syntax, and shell syntax checks passed.
- P2: 33 passed, 1 skipped. P4: 96 passed.
- P3: 20 passed. The missing P3 Person 3 workload parameters were restored byte-for-byte from the included AION handoff. The missing NEXUS reference outputs were generated by running the pinned AION engine over its supplied synthetic event log. The official Neo4j workload runners then passed against the loaded scopes: eight D004-A queries (160 measured samples and eight `PROFILE` plans) and four NEXUS queries (80 measured samples and four `PROFILE` plans).
- RDFLib parsed the ontology and SHACL shapes; PySHACL reported conformance.
- Neo4j Community 5.26.35 connectivity passed. A real write/read round-trip returned 13 graph nodes and 8 relationships; the verification graph was then removed.
- The local HTTP app served the repository UI, catalogue and Ollama status endpoints; invalid repository input returned a clear error.
- A live public-repository scan was attempted against GitHub, but the unauthenticated API returned HTTP 403 rate-limit. No live repository findings or vulnerability counts are claimed. Set `GITHUB_TOKEN` in the app's environment to retry within GitHub's authenticated rate limit.

### P3 and P6 follow-up (2026-12-13)

- P3 ran on Neo4j Community 5.26.35 with the pinned VERITAS 2/3, PREVENT 5 and NEXUS 3–13 scopes. The eight D004-A queries returned their expected scoped rows with 160 measurements total; combined median client latency was 2.56 ms and nearest-rank p95 was 5.75 ms. The four NEXUS reads returned required assessment, provenance, guardrail and 11 historical-state rows with 80 measurements total; combined median was 3.12 ms and p95 was 4.47 ms. Every query also has a separate captured `PROFILE` plan. Full outputs are [P3 D004-A workloads](verification/team-completion/p3-person3-workloads.json) and [P3 NEXUS workloads](contributions/p3/integration/results/nexus-workloads.json).
- P6 public development evaluation and scaling were rerun on macOS 26.2, arm64, Python 3.12.4. VERITAS scored 27/27 expected decisions for both full recomputation and dependency reassessment, with 5/5 expected abstentions; their median update times were 136.76 ms and 194.77 ms over eight samples. PREVENT full and incremental updates measured 144.47 ms and 190.99 ms median over eight samples. The scaling run matched full and incremental results through 58 decisions; 59 and 100 hit the ground-fact evaluation limit, while 250+ hit the event/input limit. The small synthetic results do not show incremental evaluation as faster. Detailed raw data is in [P6 VERITAS evaluation](verification/team-completion/veritas-public-evaluate.json), [P6 PREVENT measurements](verification/team-completion/prevent-public-evaluate.json), and [P6 scaling](verification/team-completion/p6-scaling-macos.json).
- The broader D001 synthetic suite scored 15/16. Its only mismatch is the cross-domain report comparison's `versions.python` field: the pinned reports say 3.12.3 while this host runs 3.12.4. Each of the four underlying domain experiment runners passed, and recursive comparison found no other differences. The observed report is [saved here](verification/team-completion/d001-public-results/d001-experiments.json), with a [machine-readable parity diagnosis](verification/team-completion/d001-cross-domain-parity.json).
- The independent P6 holdout remains unavailable, and the optional LLM arm remains unmeasured. The locally installed suggestion layer used by repository assessment is a different feature and is not evidence for that experiment.

## Workspace interface and account layer (2026-12-13)

The web home and workspace now use a black-and-gold editorial layout, a custom orbit-and-evidence AION mark, a browser-tab SVG icon, animated graph paths and nodes, scroll reveal, responsive workspace tabs, glass-flow buttons, and reduced-motion support. The project home states the real system scope and limits without decorative dashboard cards or synthetic homepage statistics. Repository assessment output is presented in expanded sections, including findings, advisory evidence, the LLM suggestion and rationale, occurrences, CBOM inventory, Neo4j relationships and node properties, source hashes, and the complete response.

Sign-in and account creation use a local SQLite database at `~/.local/share/aion-veritas/identity.sqlite3` by default. The database stores scrypt password hashes, profile information, server-side sessions, a GitHub public-repository snapshot, and up to 50 full repository assessment responses scoped to the account. Passwords and GitHub OAuth tokens are not stored in readable form. The existing read-only Neo4j graph remains the graph system of record.

GitHub linking uses an OAuth state check. It requests public account information, reads the account's public owner repositories, saves the identity and public-repository list, then discards the temporary token. No OAuth client credentials are included; an operator must set `AION_GITHUB_CLIENT_ID`, `AION_GITHUB_CLIENT_SECRET`, and the callback URL described in [account setup](docs/ACCOUNT_SETUP.md). Until configured, the connect action explains the setup requirement and public URL analysis remains available. AION does not change repository visibility.

The public project home and sign-in/create-account screens were opened in the local browser. Python compilation, Ruff, and JavaScript syntax checks passed after the account/UI changes. The 29 application tests recorded above predate the account/UI implementation; no test suite or end-to-end account/OAuth flow was run for this update.

## Local measurements

On the tested local synthetic runs with one warmup and three requests per path, median analyst wall time was 205 ms over HTTP. P4 resolution took 3.0 ms, dispatch overhead 0.9 ms and Core 199 ms. The gate took 2.41 s over HTTP, with Core and dispatch together accounting for 2.41 s. The graph took 483 ms over HTTP, including the snapshot check. Neo4j retrieval measured 30.9 ms. These windows measure different operations. Raw samples, the single new PROFILE and the full acceptance transcript are in `verification/`. Earlier teammate database benchmark sample counts are historical inputs, separate from these fresh measurements.

## Deferred and optional work

The supplied public P6 cases and scaling run are now reproduced locally; a sealed independent holdout still requires independently labeled cases and the private answer key. The repository source adapter supports public GitHub only, and a live scan needs GitHub API capacity. Neo4j is required for repository assessment graph output; other Core views retain their own behavior when the graph is unavailable. Cryptographic policy scoring, OSV ecosystems beyond PyPI/npm, code reachability and exploitability analysis remain future work. See [limitations](LIMITATIONS.md) for scope, license and reproducibility boundaries.
