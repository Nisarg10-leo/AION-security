// Reverse decision dependency through the decision's recorded justifications
// and their explicit evidence citation. Reports dependency only, not causality.
MATCH (evidence:AionEvidence {scope:$scope,id:$evidence_id})
      <-[:AION_EDGE {scope:$scope,predicate:'CITES'}]-
      (claim:AionAssertion {scope:$scope})
      <-[:AION_EDGE {scope:$scope,predicate:'JUSTIFIED_BY'}]-
      (decision:AionDecision {scope:$scope})
OPTIONAL MATCH (decision)-[:AION_EDGE {scope:$scope,predicate:'ASSESSES'}]->
               (assessment:AionAssessment {scope:$scope})
WITH decision, assessment, evidence, collect(DISTINCT claim.id) AS supporting_claim_ids
RETURN decision.id AS decision_id, decision.status AS core_status,
       assessment.id AS assessment_id, supporting_claim_ids,
       evidence.id AS evidence_id
ORDER BY decision_id, evidence_id
LIMIT $limit
