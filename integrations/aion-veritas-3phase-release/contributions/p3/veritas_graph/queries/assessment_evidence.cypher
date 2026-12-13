// Read-only proof/provenance traversal. Evidence and claim IDs come from the
// accepted Core outcome/dependency records, never from graph connectivity alone.
MATCH (decision:ProjectionRecord {kind: 'core_decision', assessmentId: $assessment_id})
      -[:HAS_REVISION]->(revision:ProjectionRecord {kind: 'decision_revision'})
WHERE revision.txSequence <= $tx_cutoff
  AND NOT EXISTS {
      MATCH (decision)-[:HAS_REVISION]->(newer:ProjectionRecord {kind: 'decision_revision'})
      WHERE newer.txSequence <= $tx_cutoff AND newer.txSequence > revision.txSequence
  }
MATCH (revision)-[:DEPENDS_ON*1..6]->(dependency:ProjectionRecord)
WHERE dependency.kind IN ['evidence', 'claim_revision']
CALL {
    WITH dependency
    WITH dependency WHERE dependency.kind = 'evidence'
    RETURN dependency AS evidence
    UNION
    WITH dependency
    MATCH (dependency:ProjectionRecord {kind: 'claim_revision'})
          -[:SUPPORTED_BY]->(evidence:ProjectionRecord {kind: 'evidence'})
    RETURN evidence
}
WITH decision, revision, dependency, evidence
WHERE evidence.txSequence <= $tx_cutoff
  AND (dependency.kind = 'evidence' OR dependency.txSequence <= $tx_cutoff)
RETURN DISTINCT decision.sourceId AS decisionId,
       revision.sourceId AS decisionRevisionId,
       revision.coreConclusionId AS coreConclusionId,
       evidence.sourceId AS evidenceId,
       evidence.sourceId AS sourceId,
       evidence.sourceRecordId AS sourceRecordId,
       evidence.snapshotId AS snapshotId,
       evidence.sourceHash AS sourceHash,
       evidence.sourcePublishedAt AS sourcePublishedAt,
       evidence.sourceModifiedAt AS sourceModifiedAt,
       evidence.observedAt AS observedAt,
       evidence.retrievedAt AS retrievedAt,
       evidence.payloadRef AS payloadRef,
       revision.qualificationsJson AS qualificationsJson
ORDER BY evidenceId
LIMIT $limit
