// Preliminary constraints and lookup indexes. All typed cybersecurity records
// also carry :Entity so IDs remain globally unique in this projection.
CREATE CONSTRAINT entity_id_unique IF NOT EXISTS
FOR (n:Entity) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT vulnerability_cve_id_unique IF NOT EXISTS
FOR (n:Vulnerability) REQUIRE n.cveId IS UNIQUE;

CREATE CONSTRAINT package_version_purl_unique IF NOT EXISTS
FOR (n:PackageVersion) REQUIRE n.purl IS UNIQUE;

CREATE CONSTRAINT evidence_id_unique IF NOT EXISTS
FOR (n:Evidence) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT claim_id_unique IF NOT EXISTS
FOR (n:Claim) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT claim_revision_id_unique IF NOT EXISTS
FOR (n:ClaimRevision) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT event_id_unique IF NOT EXISTS
FOR (n:TemporalEvent) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT conclusion_id_unique IF NOT EXISTS
FOR (n:Conclusion) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT derivation_id_unique IF NOT EXISTS
FOR (n:Derivation) REQUIRE n.id IS UNIQUE;

CREATE INDEX claim_revision_tx_seq IF NOT EXISTS
FOR (n:ClaimRevision) ON (n.txFromSeq);

CREATE INDEX claim_revision_valid_from IF NOT EXISTS
FOR (n:ClaimRevision) ON (n.validFrom);

CREATE INDEX temporal_event_seq IF NOT EXISTS
FOR (n:TemporalEvent) ON (n.sequence);
