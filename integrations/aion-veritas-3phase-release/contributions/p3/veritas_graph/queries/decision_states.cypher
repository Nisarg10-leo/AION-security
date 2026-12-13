// Read-only current or historical Core decision state.
// Set $tx_cutoff to an integer for a historical transaction view, or null for current.
MATCH (decision:ProjectionRecord {kind: 'core_decision', sourceId: $decision_id})
      -[:HAS_REVISION]->(revision:ProjectionRecord {kind: 'decision_revision'})
WHERE ($tx_cutoff IS NULL OR revision.txSequence <= $tx_cutoff)
  AND NOT EXISTS {
      MATCH (decision)-[:HAS_REVISION]->(newer:ProjectionRecord {kind: 'decision_revision'})
      WHERE ($tx_cutoff IS NULL OR newer.txSequence <= $tx_cutoff)
        AND newer.txSequence > revision.txSequence
  }
RETURN decision.sourceId AS decisionId,
       revision.sourceId AS decisionRevisionId,
       revision.coreConclusionId AS coreConclusionId,
       revision.state AS state,
       revision.txSequence AS recordedSequence,
       revision.ontologyVersion AS ontologyVersion,
       revision.rulePin AS rulePin,
       revision.qualificationsJson AS qualificationsJson,
       revision.proofMetadataJson AS proofMetadataJson
ORDER BY recordedSequence DESC
LIMIT $limit
