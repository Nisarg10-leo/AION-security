# Planned comparative run prerequisites

Use the [research specification](../../docs/research/protocol.md) for hypotheses, arms, metrics and reporting. Before opening a held-out run, record the following in a versioned run manifest.

- Code revision, adapter versions and dependency lock digest.
- Fixed model identifier, invocation settings, seeds or replicate IDs, prompt hashes and per-arm deviations.
- Initial ontology version and digest, source snapshot digests, schema versions, cutoff schedule and admissible evidence rules.
- Task IDs, strata, competency question IDs, sample size, paired analysis and noninferiority and improvement thresholds.
- Per-stage token limits, latency measurement points, hardware or billing units, timeout and retry rules.
- Evidence and candidate selection rules fixed from development data, final configuration digest, and the independent evaluator's answer-key version or digest. Keep the answer key with the independent team.

GENESIS verifies the engineering path locally. Run manifests and baseline execution are future deliverables.
