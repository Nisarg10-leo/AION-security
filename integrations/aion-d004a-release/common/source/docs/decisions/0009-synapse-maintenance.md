# ADR 0009 · Recompute changed predicate components

Status accepted for SYNAPSE.

Retain the synchronous whole-program evaluator as an oracle. Maintain current results by redoing affected predicate components with a rule agenda. Qualify outputs with their snapshot, cutoff, trust policy and rule pin. Publish complete views atomically and report stale or exhausted views without proof data. Reconstruct historical proof from the authoritative events and pinned rules.
