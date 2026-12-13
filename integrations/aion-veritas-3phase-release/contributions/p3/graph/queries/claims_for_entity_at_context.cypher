// Parameters: $entityId, $txCutoff (integer sequence), $validAt (ISO instant),
// $includeUnknownValidity (boolean). Claim revisions are append-only snapshots.
MATCH (e:Entity {id: $entityId})<-[:ABOUT]-(c:Claim)-[:HAS_REVISION]->(r:ClaimRevision)
WHERE r.txFromSeq <= $txCutoff
  AND (properties(r)['txToSeq'] IS NULL OR $txCutoff < properties(r)['txToSeq'])
  AND c.id IN $claimIds
  AND (r.validityUnknown = true
       AND $includeUnknownValidity = true
       OR r.validityUnknown = false
       AND (r.validFrom IS NULL OR r.validFrom <= datetime($validAt))
       AND (properties(r)['validTo'] IS NULL OR datetime($validAt) < properties(r)['validTo']))
OPTIONAL MATCH (r)-[:SUPPORTED_BY]->(ev:Evidence)
WHERE ev.sourceId IN r.sourceIds
RETURN c.id AS claimId, r.id AS revisionId, r.predicate AS predicate,
       properties(r)['objectValue'] AS objectValue, r.status AS status,
       r.validFrom AS validFrom, properties(r)['validTo'] AS validTo,
       r.validityUnknown AS validityUnknown,
       collect(DISTINCT ev { .id, .sourceId, .recordId, .snapshotId,
                             .sourceObservedAt, .sourcePublishedAt,
                             .sourceModifiedAt, .retrievedAt }) AS evidence
ORDER BY claimId, revisionId
