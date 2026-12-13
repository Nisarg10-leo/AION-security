// Scoped Core assessment projection for one modeled business asset.
// Returns modeled assessment status and directly linked context; it does not
// infer exploitability from graph connectivity.
MATCH (asset:RdfBusinessAsset {scope:$scope,id:$asset_id})
      <-[r:AION_EDGE {scope:$scope,predicate:'AFFECTS_ASSET'}]-(assessment:AionAssessment {scope:$scope})
OPTIONAL MATCH (assessment)-[m:AION_EDGE {scope:$scope,predicate:'MODELED_DEPLOYMENT'}]->(deployment:RdfDeployment {scope:$scope})
RETURN assessment.id AS assessment_id, assessment.status AS core_status,
       collect(DISTINCT deployment.id) AS modeled_deployment_ids,
       asset.id AS business_asset_id
ORDER BY assessment_id
LIMIT $limit
