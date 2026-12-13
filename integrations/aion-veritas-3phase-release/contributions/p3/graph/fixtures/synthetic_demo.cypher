// Synthetic-only demo fixture; CVE-like identifier is intentionally fictitious.
MERGE (app:Entity:Application {id: 'app:payments-api'})
SET app.name = 'payments-api', app.environment = 'production';
MERGE (repo:Entity:Repository {id: 'repo:payments-api'})
SET repo.host = 'example.invalid', repo.path = 'acme/payments-api';
MERGE (pkg:Entity:Package {id: 'pkg:pkg:npm/example-lib'})
SET pkg.ecosystem = 'npm', pkg.name = 'example-lib', pkg.normalizedName = 'npm/example-lib';
MERGE (pkg2:Entity:Package {id: 'pkg:pkg:npm/transitive-helper'})
SET pkg2.ecosystem = 'npm', pkg2.name = 'transitive-helper', pkg2.normalizedName = 'npm/transitive-helper';
MERGE (v120:Entity:PackageVersion {id: 'pkgver:example-lib:1.2.0'})
SET v120.version = '1.2.0', v120.purl = 'pkg:npm/example-lib@1.2.0';
MERGE (v130:Entity:PackageVersion {id: 'pkgver:example-lib:1.3.0'})
SET v130.version = '1.3.0', v130.purl = 'pkg:npm/example-lib@1.3.0';
MERGE (helperv:Entity:PackageVersion {id: 'pkgver:transitive-helper:4.0.0'})
SET helperv.version = '4.0.0', helperv.purl = 'pkg:npm/transitive-helper@4.0.0';
MERGE (vuln:Entity:Vulnerability {id: 'vuln:synthetic:CVE-2099-0001'})
SET vuln.cveId = 'CVE-2099-0001', vuln.title = 'Synthetic demonstration issue';
MERGE (advA:Entity:Advisory {id: 'advisory:synthetic:vendor-1'})
SET advA.publishedAt = datetime('2026-01-10T00:00:00Z'), advA.modifiedAt = datetime('2026-01-11T00:00:00Z');
MERGE (advB:Entity:Advisory {id: 'advisory:synthetic:registry-1'})
SET advB.publishedAt = datetime('2026-01-12T00:00:00Z'), advB.modifiedAt = datetime('2026-01-12T00:00:00Z');
MERGE (srcA:Entity:Source {id: 'source:synthetic:vendor'}) SET srcA.name = 'Synthetic Vendor Feed';
MERGE (srcB:Entity:Source {id: 'source:synthetic:registry'}) SET srcB.name = 'Synthetic Package Registry';
MERGE (e1:Evidence {id: 'evidence:synthetic:dependency-1'})
SET e1.sourceId = 'source:synthetic:vendor', e1.recordId = 'dependency-1', e1.snapshotId = 'snapshot:demo:1',
    e1.sourceObservedAt = datetime('2026-01-10T00:00:00Z'), e1.sourcePublishedAt = null,
    e1.sourceModifiedAt = null, e1.retrievedAt = datetime('2026-01-10T00:05:00Z'),
    e1.payloadRef = 'synthetic://dependency-1';
MERGE (e2:Evidence {id: 'evidence:synthetic:advisory-vendor'})
SET e2.sourceId = 'source:synthetic:vendor', e2.recordId = 'vendor-1', e2.snapshotId = 'snapshot:demo:1',
    e2.sourceObservedAt = datetime('2026-01-10T00:00:00Z'), e2.sourcePublishedAt = datetime('2026-01-10T00:00:00Z'),
    e2.sourceModifiedAt = datetime('2026-01-11T00:00:00Z'), e2.retrievedAt = datetime('2026-01-11T00:05:00Z'),
    e2.payloadRef = 'synthetic://vendor-advisory-1';
MERGE (e3:Evidence {id: 'evidence:synthetic:advisory-registry'})
SET e3.sourceId = 'source:synthetic:registry', e3.recordId = 'registry-1', e3.snapshotId = 'snapshot:demo:1',
    e3.sourceObservedAt = datetime('2026-01-12T00:00:00Z'), e3.sourcePublishedAt = datetime('2026-01-12T00:00:00Z'),
    e3.sourceModifiedAt = datetime('2026-01-12T00:00:00Z'), e3.retrievedAt = datetime('2026-01-12T00:05:00Z'),
    e3.payloadRef = 'synthetic://registry-advisory-1';

MATCH (app:Application {id: 'app:payments-api'}), (repo:Repository {id: 'repo:payments-api'})
MERGE (app)-[:STORED_IN]->(repo);
MATCH (app:Application {id: 'app:payments-api'}), (pkg:Package {id: 'pkg:pkg:npm/example-lib'})
MERGE (app)-[:DEPENDS_ON {claimId: 'claim:demo:app-depends-example', revisionId: 'rev:demo:app-depends-example:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z'), evidenceIds: ['evidence:synthetic:dependency-1']}]->(pkg);
MATCH (pkg:Package {id: 'pkg:pkg:npm/example-lib'}), (pkg2:Package {id: 'pkg:pkg:npm/transitive-helper'})
MERGE (pkg)-[:DEPENDS_ON {claimId: 'claim:demo:example-depends-helper', revisionId: 'rev:demo:example-depends-helper:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z'), evidenceIds: ['evidence:synthetic:dependency-1']}]->(pkg2);
MATCH (pkg:Package {id: 'pkg:pkg:npm/example-lib'}), (v120:PackageVersion {id: 'pkgver:example-lib:1.2.0'})
MERGE (pkg)-[:HAS_VERSION {claimId: 'claim:demo:example-has-v120', revisionId: 'rev:demo:example-has-v120:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z')}]->(v120);
MATCH (pkg:Package {id: 'pkg:pkg:npm/example-lib'}), (v130:PackageVersion {id: 'pkgver:example-lib:1.3.0'})
MERGE (pkg)-[:HAS_VERSION {claimId: 'claim:demo:example-has-v130', revisionId: 'rev:demo:example-has-v130:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z')}]->(v130);
MATCH (pkg:Package {id: 'pkg:pkg:npm/transitive-helper'}), (helperv:PackageVersion {id: 'pkgver:transitive-helper:4.0.0'})
MERGE (pkg)-[:HAS_VERSION {claimId: 'claim:demo:helper-has-v400', revisionId: 'rev:demo:helper-has-v400:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z')}]->(helperv);
MATCH (vuln:Vulnerability {cveId: 'CVE-2099-0001'}), (v120:PackageVersion {id: 'pkgver:example-lib:1.2.0'})
MERGE (vuln)-[:AFFECTS {claimId: 'claim:demo:vuln-affects-v120', revisionId: 'rev:demo:vuln-affects-v120:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z'), evidenceIds: ['evidence:synthetic:advisory-vendor']}]->(v120);
MATCH (vuln:Vulnerability {cveId: 'CVE-2099-0001'}), (helperv:PackageVersion {id: 'pkgver:transitive-helper:4.0.0'})
MERGE (vuln)-[:AFFECTS {claimId: 'claim:demo:vuln-affects-helper', revisionId: 'rev:demo:vuln-affects-helper:1',
    status: 'accepted', txFromSeq: 1, validFrom: datetime('2026-01-01T00:00:00Z'), evidenceIds: ['evidence:synthetic:advisory-vendor']}]->(helperv);
MATCH (adv:Advisory {id: 'advisory:synthetic:vendor-1'}), (vuln:Vulnerability {cveId: 'CVE-2099-0001'})
MERGE (adv)-[:DESCRIBES]->(vuln);
MATCH (adv:Advisory {id: 'advisory:synthetic:registry-1'}), (vuln:Vulnerability {cveId: 'CVE-2099-0001'})
MERGE (adv)-[:DESCRIBES]->(vuln);
MATCH (adv:Advisory {id: 'advisory:synthetic:vendor-1'}), (src:Source {id: 'source:synthetic:vendor'})
MERGE (adv)-[:REPORTED_BY]->(src);
MATCH (adv:Advisory {id: 'advisory:synthetic:registry-1'}), (src:Source {id: 'source:synthetic:registry'})
MERGE (adv)-[:REPORTED_BY]->(src);
MATCH (adv:Advisory {id: 'advisory:synthetic:vendor-1'}), (pkg:Package {id: 'pkg:pkg:npm/example-lib'})
MERGE (adv)-[:CLAIMS_AFFECTED_RANGE {claimId: 'claim:demo:range-vendor', revisionId: 'rev:demo:range-vendor:1',
    status: 'accepted', affectedRange: '<=1.2.0', txFromSeq: 1, evidenceIds: ['evidence:synthetic:advisory-vendor']}]->(pkg);
MATCH (adv:Advisory {id: 'advisory:synthetic:registry-1'}), (pkg:Package {id: 'pkg:pkg:npm/example-lib'})
MERGE (adv)-[:CLAIMS_AFFECTED_RANGE {claimId: 'claim:demo:range-registry', revisionId: 'rev:demo:range-registry:1',
    status: 'accepted', affectedRange: '<1.2.0', txFromSeq: 2, evidenceIds: ['evidence:synthetic:advisory-registry']}]->(pkg);

MATCH (vuln:Vulnerability {cveId: 'CVE-2099-0001'}),
      (e2:Evidence {id: 'evidence:synthetic:advisory-vendor'}),
      (e3:Evidence {id: 'evidence:synthetic:advisory-registry'})
MERGE (c:Claim {id: 'claim:demo:vulnerability-affects-version'})
MERGE (r1:ClaimRevision {id: 'rev:demo:vulnerability-affects-version:1'})
SET r1.predicate = 'AFFECTS', r1.status = 'accepted', r1.txFromSeq = 1,
    r1.validityUnknown = false, r1.validFrom = datetime('2026-01-01T00:00:00Z'),
    r1.recordedAt = datetime('2026-01-10T00:05:01Z'), r1.sourceIds = ['source:synthetic:vendor'],
    r1.affectedRange = '<=1.2.0', r1.snapshotId = 'snapshot:demo:1'
MERGE (r2:ClaimRevision {id: 'rev:demo:vulnerability-affects-version:2'})
SET r2.predicate = 'AFFECTS', r2.status = 'withdrawn', r2.txFromSeq = 3,
    r2.validityUnknown = false, r2.validFrom = datetime('2026-01-01T00:00:00Z'),
    r2.recordedAt = datetime('2026-01-13T00:05:01Z'), r2.sourceIds = ['source:synthetic:vendor'],
    r2.affectedRange = '<=1.2.0', r2.snapshotId = 'snapshot:demo:2'
MERGE (c)-[:ABOUT]->(vuln)
MERGE (c)-[:HAS_REVISION]->(r1)
MERGE (c)-[:HAS_REVISION]->(r2)
MERGE (r1)-[:SUPPORTED_BY {ordinal: 0}]->(e2)
MERGE (r2)-[:SUPPORTED_BY {ordinal: 0}]->(e2);

MATCH (vuln:Vulnerability {cveId: 'CVE-2099-0001'}),
      (e3:Evidence {id: 'evidence:synthetic:advisory-registry'})
MERGE (c2:Claim {id: 'claim:demo:registry-affected-range'})
MERGE (rr:ClaimRevision {id: 'rev:demo:registry-affected-range:1'})
SET rr.predicate = 'AFFECTS', rr.status = 'accepted', rr.txFromSeq = 2,
    rr.validityUnknown = false, rr.validFrom = datetime('2026-01-01T00:00:00Z'),
    rr.recordedAt = datetime('2026-01-12T00:05:01Z'), rr.sourceIds = ['source:synthetic:registry'],
    rr.affectedRange = '<1.2.0', rr.snapshotId = 'snapshot:demo:1'
MERGE (c2)-[:ABOUT]->(vuln)
MERGE (c2)-[:HAS_REVISION]->(rr)
MERGE (rr)-[:SUPPORTED_BY {ordinal: 0}]->(e3);

MATCH (r1:ClaimRevision {id: 'rev:demo:vulnerability-affects-version:1'}),
      (r2:ClaimRevision {id: 'rev:demo:vulnerability-affects-version:2'}),
      (rr:ClaimRevision {id: 'rev:demo:registry-affected-range:1'})
MERGE (event1:TemporalEvent {id: 'event:demo:1'})
SET event1.sequence = 1, event1.committedAt = datetime('2026-01-10T00:05:01Z'), event1.kind = 'claim_recorded'
MERGE (event1)-[:AFFECTS]->(r1)
MERGE (event2:TemporalEvent {id: 'event:demo:2'})
SET event2.sequence = 2, event2.committedAt = datetime('2026-01-12T00:05:01Z'), event2.kind = 'claim_recorded'
MERGE (event2)-[:AFFECTS]->(rr)
MERGE (event3:TemporalEvent {id: 'event:demo:3'})
SET event3.sequence = 3, event3.committedAt = datetime('2026-01-13T00:05:01Z'), event3.kind = 'claim_withdrawn'
MERGE (event3)-[:AFFECTS]->(r2);
