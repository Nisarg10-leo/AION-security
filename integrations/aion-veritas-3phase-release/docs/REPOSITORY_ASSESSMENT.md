# Repository SBOM and CBOM assessment

## Input and scope

Enter a public GitHub repository URL. AION pins the default branch to a commit and reads bounded files through GitHub's read-only API; it does not clone or execute repository code. It can analyze repositories written in common languages and configuration formats, including Python, JavaScript/TypeScript, Java/Kotlin, Go, Rust, Ruby, PHP, C/C++, C#, Swift, Dart, shell, SQL, Terraform, and common web and infrastructure configuration.

AION inventories recognized source/configuration file types and reviews a deterministic sample of at most 80 text files and 8 MB total, with a 256 KB per-file cap. It looks for a small set of language-agnostic patterns such as possible embedded private-key markers, hard-coded credentials, disabled TLS verification, shell execution boundaries, and dynamic code evaluation. Results are review signals with file and line references, not confirmed vulnerabilities. Raw source contents and matched credential values are not retained, sent to the LLM, or put in Neo4j. The sample may miss important files and the heuristics can produce false positives.

The dependency adapter currently parses requirements*.txt, npm package-lock.json, SPDX JSON, and CycloneDX JSON SBOM/CBOM, up to 50 files of 2 MB each, 5,000 occurrences, 250 distinct exact releases, and 500 advisory IDs per run. Other dependency formats and ecosystems remain unassessed even when their files are inventoried. The source review can still return a partial result when no supported dependency manifest is present.

GitHub's unauthenticated public API has a low rate limit. If needed, set GITHUB_TOKEN in the shell that starts AION, using a token with public-repository read access. The app never returns or stores the token in the assessment graph.

## Software findings

Only exact PyPI and npm package versions are queried against the live OSV API. Package names and versions are sent to OSV. A completed exact-version query with returned records is Affected; a completed query with no match is No matching advisory; a failed lookup is Needs review. No match does not prove safety, and package-level matching does not prove code reachability or exploitability. The source commit, manifest blob IDs and content hashes, query time, OSV record IDs, and source references are shown with results.

The report distinguishes a unique exact release from its source occurrences. The occurrence view identifies whether a package was direct or transitive and preserves parent keys from the SBOM/lockfile. Unresolved occurrences are shown separately. When no supported dependency manifest was found, dependency counts are Not assessed; zero findings are never presented as a clean dependency result.

## Source review

The source review reports the detected language/configuration inventory, the sampled file paths, commit-pinned Git blob IDs and SHA-256 digests, and any heuristic signals with line numbers and reviewer guidance. It does not claim complete source coverage, prove exploitability, or make a safety determination. The local language model receives dependency findings only and does not receive source text or source-review signals.

## CBOM inventory and handling

CycloneDX components of type `cryptographic-asset` are added to the graph as a CBOM inventory. The report presents a safe-field subset of algorithm, protocol, certificate, and related-material properties. Raw values, fingerprints, key material, certificate subject/issuer names, and unapproved fields are omitted from the report and graph. CBOM content is not sent to OSV or the local model.

CBOM results are labeled `INVENTORY_ONLY`. They do not declare cryptographic safety, compliance, or post-quantum readiness; a governed crypto policy and evaluation rules are future inputs.

## Neo4j knowledge graph and ontology checks

The graph includes repository, assessment, sampled source-file snapshot, source-review signal, manifest snapshot, dependency occurrence, exact dependency release, OSV query, advisory revision, evidence, and cryptographic asset nodes. Relationships preserve manifest provenance, dependency edges, advisory citations, and CBOM inventory relationships. The graph is checked against the class, domain, and range declarations in `ontology/aion.ttl` before Neo4j writes it. The interface shows the stored graph read back from Neo4j.

Neo4j must be provisioned and running before a repository assessment. From the release root:

```bash
./bootstrap.sh
./scripts/provision-graph.sh
./start.sh
```

The application listens on `127.0.0.1:8765`; its graph service binds only to `127.0.0.1:17687`.

## Reviewable LLM suggestions

The local Ollama model may return a plain-language suggestion and explain why. The structured response follows [repository-remediation-suggestion.v1](../schemas/repository-remediation-suggestion.v1.json): each item includes its action category, OSV evidence IDs, manifest paths, candidate versions, suggestion, rationale, review steps, and explicit `changes_applied: false` status. The LLM cannot set assessment statuses, create findings, write to Neo4j, edit files, or push changes. The application constructs candidate versions from OSV records matching the exact ecosystem and package; candidates still need compatibility and range review.

The UI displays whether the local Ollama model is available. The installed Qwen3.5 2B Q4_K_M model runs locally; start Ollama in another terminal from the parent `AION_Person5` folder:

```bash
OLLAMA_MODELS="$PWD/.models/ollama" OLLAMA_NO_CLOUD=1 ollama serve
```

The model receives bounded software-finding facts: package/version, deterministic assessment reason, OSV advisory IDs, affected ranges, and candidate fixed versions. It receives no source code or CBOM data. If Ollama is offline or fails to return a valid item, the API returns clearly labeled deterministic guidance; the scan and graph still complete.

## Limitations

- Only public GitHub repositories and bounded file/repository sizes are supported. Source review covers common languages but samples at most 80 files and is not a complete SAST scan.
- Dependency parsing is limited to the listed formats; OSV queries cover exact PyPI and npm versions. Other dependency formats and ecosystems remain explicitly unassessed.
- A missing advisory match is not a safety finding. Reachability and exploitability require separate evidence.
- CBOM asset inventory is not yet scored against an approved cryptographic policy.
- Suggestions do not modify repositories or prove that a remediation works. A maintainer must check compatibility, apply any change through the repository's normal workflow, run tests, and rescan.
- The legacy three-phase sample workflow remains fixture-based and is distinct from this live repository assessment.
