// VERITAS is a projection of D001/VERITAS ontology IDs; it declares no ontology.
CREATE CONSTRAINT veritas_record_id_unique IF NOT EXISTS
FOR (n:ProjectionRecord) REQUIRE n.id IS UNIQUE;

CREATE INDEX veritas_kind_source_lookup IF NOT EXISTS
FOR (n:ProjectionRecord) ON (n.kind, n.sourceId);

CREATE INDEX veritas_claim_revision_lookup IF NOT EXISTS
FOR (n:ProjectionRecord) ON (n.kind, n.claimId, n.txSequence);

CREATE INDEX veritas_evidence_source_lookup IF NOT EXISTS
FOR (n:ProjectionRecord) ON (n.kind, n.sourceId, n.sourceRecordId);
