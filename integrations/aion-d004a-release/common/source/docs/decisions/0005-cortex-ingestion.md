# ADR 0005 · Atomic ingestion and separate provenance decisions

Status accepted for CORTEX.

Bind source ingestion to a selected domain/version and an opaque capability. Validate the whole staged corpus before a single commit. Require observed source alignment and report reference, integrity, authenticity and semantic support separately.

Use v2 envelopes around the existing v1 records to preserve their wire format. Keep quarantine outside committed state. The in-memory implementation establishes transaction and trust invariants that a later durable adapter will need to reproduce.
