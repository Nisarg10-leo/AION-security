// Read-only reverse dependency traversal. This reports dependency, not risk,
// exploitability, causality, or a newly inferred decision.
MATCH path=(decision:ProjectionRecord {kind: 'core_decision'})
      -[:HAS_REVISION]->(revision:ProjectionRecord {kind: 'decision_revision'})
      -[:DEPENDS_ON*1..6]->(dependency:ProjectionRecord)
WHERE dependency.kind IN ['evidence', 'claim_revision']
OPTIONAL MATCH (dependency)-[:SUPPORTED_BY]->(support:ProjectionRecord {kind: 'evidence', sourceId: $evidence_id})
WITH path, decision, revision, dependency,
     CASE WHEN dependency.kind = 'evidence' AND dependency.sourceId = $evidence_id
          THEN dependency ELSE support END AS evidence
WHERE evidence IS NOT NULL
  AND evidence.txSequence <= $tx_cutoff
  AND revision.txSequence <= $tx_cutoff
  AND NOT EXISTS {
      MATCH (decision)-[:HAS_REVISION]->(newer:ProjectionRecord {kind: 'decision_revision'})
      WHERE newer.txSequence <= $tx_cutoff AND newer.txSequence > revision.txSequence
  }
RETURN DISTINCT decision.sourceId AS decisionId,
       revision.sourceId AS decisionRevisionId,
       revision.coreConclusionId AS coreConclusionId,
       revision.state AS state,
       revision.txSequence AS recordedSequence,
       [node IN nodes(path) | coalesce(node.sourceId, node.kind)] AS dependencyPath
ORDER BY decisionId
LIMIT $limit
