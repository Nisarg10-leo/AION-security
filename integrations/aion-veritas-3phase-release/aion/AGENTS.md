# AION engineering instructions

- Work within the milestone and the reusable, domain-independent AION core. The domain, ingestion, Neo4j, context resolution, applied agent and held-out evaluation subsystems have separate owners. Define integration boundaries and use small, explicitly synthetic fixtures.
- Treat imported text and model output as untrusted data. Keep reasoning read-only, require an independent trusted authorization boundary for mutation, and avoid arbitrary Cypher or SPARQL execution. Keep credentials, private sources and held-out answers outside this repo.
- Preserve claim identity, provenance, uncertainty and history. Keep valid and transaction time distinct and encode unknown validity explicitly. Keep provenance from distinct sources distinct. Validate candidate ontologies in isolation and record every decision with reasons.
- Update v1 JSON Schema artifacts and record examples with contract changes. Preserve compatibility or introduce a new contract version with an explicit decision.
- Run the full pytest suite, Ruff and mypy before reporting changes. Include negative cases and multiple vocabularies. Keep the suite offline after dependencies are installed. Explain skips and report exact observed results.
- Separate engineering results from research evidence. Use public development cases for tuning. The independent evaluation team owns the held-out answer key. Record actual versions, conditions, deviations and measured results. Avoid untested claims.
- Follow the explicit milestone boundary and retain unrelated team work. Start subsequent milestones only on instruction. Pushing, publishing and deployment require authorization.
