// Set $scope to reference-load/scope.txt (or the selected scope), and the remaining IDs to
// synthetic fixtures. Use veritas cutoff 3 for event-to-decision cases and cutoff 2 as $previousScope.
// Example IDs: synthetic:veritas:decision-checkout, synthetic:veritas:critical-payment-data,
// synthetic:prevent:remove-checkout-primary, synthetic:d001:repo-transitive.
// $claim and $event are exact claim/event IDs from the projected evidence or replay example.
// Run all queries with PROFILE separately from timings. Record exact parameters and returned rows.

// Q1. Bounded dependency traversal, compare exact resolved releases against SYNAPSE premises.
PROFILE MATCH p=(r:RdfSoftwareRepository {scope:$scope,id:$repository})
                 -[:AION_EDGE*1..8]->(v:RdfPackageVersion {scope:$scope})
WHERE all(e IN relationships(p) WHERE e.scope=$scope AND
      e.predicate IN ['repositoryHasDependency','dependencyHasChildOccurrence','dependencyResolvesToVersion'])
RETURN DISTINCT v.id AS release, length(p) AS edges;

// Q2. Claim provenance, compare source revision identifiers to the authoritative claim citation.
PROFILE MATCH (a:AionAssertion {scope:$scope,id:$claim})-[e:AION_EDGE]->(s:AionEvidence {scope:$scope})
WHERE e.predicate='CITES'
RETURN a.id AS claim, s.id AS evidence, s.detail_json AS attributed_record;

// Q3. Scoped business asset exposure.
PROFILE MATCH (assessment:AionAssessment {scope:$scope})-[e:AION_EDGE]->
              (asset:RdfBusinessAsset {scope:$scope,id:$asset})
WHERE e.predicate='AFFECTS_ASSET'
RETURN assessment.id, assessment.status, assessment.detail_json;

// Q4. Decision justification and direct source references.
PROFILE MATCH (d:AionDecision {scope:$scope,id:$decision})-[j:AION_EDGE]->(a:AionAssertion {scope:$scope})
              -[c:AION_EDGE]->(s:AionEvidence {scope:$scope})
WHERE j.predicate='JUSTIFIED_BY' AND c.predicate='CITES'
RETURN DISTINCT a.id AS claim, s.id AS evidence;

// Q5. Decisions affected by one authoritative event.
PROFILE MATCH (e:AionEvent {scope:$scope,id:$event})-[r:AION_EDGE]->(x:AionDecisionChange {scope:$scope})
              -[d:AION_EDGE]->(decision:AionDecision {scope:$scope})
WHERE r.predicate='REASSESSED' AND d.predicate='CHANGES_DECISION'
RETURN DISTINCT decision.id, x.detail_json AS reassessment;

// Q6. Historical assessment join across two materialized source scopes.
PROFILE MATCH (h:AionDecision {scope:$previousScope,id:$decision}), (n:AionDecision {scope:$scope,id:$decision})
RETURN h.status AS historical_status, n.status AS current_status, h.detail_json AS historical_proof;

// Q7. Guardrail history and most recent revision for an asset.
PROFILE MATCH (g:AionGuardrail {scope:$scope})-[r:AION_EDGE]->(a:RdfBusinessAsset {scope:$scope,id:$asset})
WHERE r.predicate='PROTECTS_ASSET'
RETURN g.id AS revision, g.status, g.sequence, g.detail_json ORDER BY g.sequence DESC, g.id;

// Q8. Current approved change-evaluation result.
PROFILE MATCH (g:AionGate {scope:$scope,id:$change})
RETURN g.id, g.status, g.detail_json;
