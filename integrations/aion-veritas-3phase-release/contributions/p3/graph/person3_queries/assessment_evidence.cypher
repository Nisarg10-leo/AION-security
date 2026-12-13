// Follow only the Core-recorded proof shape from an assessment to premises,
// then through each claim's explicit CITES edge to its evidence record.
MATCH (assessment:AionAssessment {scope:$scope,id:$assessment_id})
      -[:AION_EDGE {scope:$scope,predicate:'GROUNDED_BY'}]->
      (derivation:AionDerivation {scope:$scope})
      -[:AION_EDGE {scope:$scope,predicate:'PREMISE'}]->
      (claim:AionAssertion {scope:$scope})
      -[:AION_EDGE {scope:$scope,predicate:'CITES'}]->
      (evidence:AionEvidence {scope:$scope})
RETURN DISTINCT assessment.id AS assessment_id,
       derivation.id AS derivation_id, claim.id AS claim_id,
       evidence.id AS evidence_id, evidence.detail_json AS provenance
ORDER BY evidence_id, claim_id
LIMIT $limit
