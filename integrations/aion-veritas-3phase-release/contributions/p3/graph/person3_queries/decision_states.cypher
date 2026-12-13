// Exact current and historical pinned-scope states from Core-produced decisions.
MATCH (current:AionDecision {scope:$scope,id:$decision_id})
OPTIONAL MATCH (historical:AionDecision {scope:$historical_scope,id:$decision_id})
RETURN current.id AS decision_id,
       current.status AS current_status, current.scope AS current_scope,
       historical.status AS historical_status, historical.scope AS historical_scope
LIMIT $limit
