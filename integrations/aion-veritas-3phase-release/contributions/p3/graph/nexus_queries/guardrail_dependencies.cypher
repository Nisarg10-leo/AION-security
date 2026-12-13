// Guardrail links are projection metadata. Their status and supporting proof
// references come from the NEXUS Core gate/lifecycle output.
MATCH (guardrail:AionGuardrail {scope:$scope,guardrail_id:$guardrail_id})
OPTIONAL MATCH (guardrail)-[:AION_LINK {scope:$scope,role:'evaluated_composition'}]->(combined:RdfCombinedExposureAssessment {scope:$scope})
OPTIONAL MATCH (guardrail)-[:AION_LINK {scope:$scope,role:'evaluated_asset'}]->(asset:RdfBusinessAsset {scope:$scope})
OPTIONAL MATCH (guardrail)-[:AION_LINK {scope:$scope,role:'evaluates_change'}]->(change:AionNexusChange {scope:$scope})
OPTIONAL MATCH (guardrail)-[p:AION_LINK {scope:$scope,role:'supporting_proof'}]->(proof:AionNode {scope:$scope})
RETURN guardrail.id AS guardrail_revision_id,guardrail.guardrail_id AS guardrail_id,
       guardrail.status AS status,guardrail.sequence AS recorded_sequence,
       combined.id AS combined_id,asset.id AS asset_id,change.id AS change_id,
       collect(DISTINCT proof.id) AS supporting_proof_ids
ORDER BY recorded_sequence DESC
LIMIT $limit
