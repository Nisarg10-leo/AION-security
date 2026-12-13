// Return the exact rule-produced support edges, proof IDs, claim IDs, and
// evidence IDs attributed by the Core response for this pinned scope.
MATCH (result:AionNexusResult {scope:$scope,id:$combined_id})
      -[:AION_LINK {scope:$scope,role:'request_result_for'}]->
      (assessment:RdfCombinedExposureAssessment {scope:$scope,id:$combined_id})
OPTIONAL MATCH (assessment)-[support:AION_EDGE {scope:$scope,predicate:'combinedSupportedBy'}]->
               (requirement:RdfJointExposureRequirement {scope:$scope})
WITH result,collect(DISTINCT requirement.id) AS requirement_ids,
     collect(DISTINCT support.assertion_id) AS supporting_derivation_ids
CALL (result) {
  OPTIONAL MATCH (result)-[:AION_LINK {scope:$scope,role:'proof'}]->
                 (proof:AionDerivation {scope:$scope})
  RETURN collect(DISTINCT proof.id) AS proof_ids
}
CALL (result) {
  OPTIONAL MATCH (result)-[:AION_LINK {scope:$scope,role:'proof_citation'}]->
                 (claim:AionAssertion {scope:$scope})
  OPTIONAL MATCH (claim)-[:AION_EDGE {scope:$scope,predicate:'CITES'}]->
                 (evidence:AionEvidence {scope:$scope})
  RETURN collect(DISTINCT claim.id) AS cited_claim_ids,
         collect(DISTINCT evidence.id) AS evidence_ids
}
RETURN result.status AS core_status,requirement_ids,supporting_derivation_ids,
       proof_ids,cited_claim_ids,evidence_ids
LIMIT $limit
