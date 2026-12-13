// Read-only. $asset_class_ids, $exposure_class_ids, and $predicate_ids are exact
// ontology identifiers supplied by the D001/VERITAS adapter; no labels are invented.
// max_hops is capped to 5 by the Python boundary; Cypher traversal stays fixed/bounded.
MATCH path=(asset:ProjectionRecord {id: $asset_key, kind: 'entity'})
          -[:MODELS*1..5]-(exposure:ProjectionRecord {kind: 'entity'})
WHERE length(path) <= $max_hops
  AND asset.sourceId = $asset_id
  AND asset.classId IN $asset_class_ids
  AND exposure.sourceId <> $asset_id
  AND (size($exposure_class_ids) = 0 OR exposure.classId IN $exposure_class_ids)
  AND all(edge IN relationships(path) WHERE
      edge.predicateId IN $predicate_ids
      AND edge.ontologyVersion IN $ontology_pins
      AND edge.projectionActive = true
      AND edge.txSequence <= $tx_cutoff
      AND (edge.validFrom IS NULL OR datetime(edge.validFrom) <= datetime($valid_at))
      AND (properties(edge)['validTo'] IS NULL OR datetime($valid_at) < datetime(properties(edge)['validTo']))
      AND NOT EXISTS {
          MATCH (newer:ProjectionRecord {kind: 'claim_revision', claimId: edge.claimId})
          WHERE newer.txSequence <= $tx_cutoff AND newer.txSequence > edge.txSequence
      })
RETURN DISTINCT exposure.sourceId AS exposureId,
       exposure.classId AS exposureClassId,
       [node IN nodes(path) | node.sourceId] AS entityPath,
       [edge IN relationships(path) | {
           claimId: edge.claimId, revisionId: edge.revisionId,
           predicateId: edge.predicateId, coreStatus: edge.coreStatus,
           sourceEvidenceIds: edge.evidenceIds,
           ontologyVersion: edge.ontologyVersion
       }] AS assertions
ORDER BY exposureId
LIMIT $limit
