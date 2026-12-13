// Execute each read-only workload individually with explicit bound parameters.

// 1. List scoped combined assessments.
MATCH (n:AionSentinelRecord {scopeKey: $scopeKey, kind: 'CombinedAssessment'})
RETURN n.recordId AS assessment, n.configuration AS config, n.state AS state
ORDER BY assessment;

// 2. Read the exact participant pair.
MATCH (c:AionSentinelRecord {scopeKey: $scopeKey, kind: 'CombinedAssessment', recordId: $combinedId})
      -[r:AION_SENTINEL_REL]->(f:AionSentinelRecord {scopeKey: $scopeKey, kind: 'Finding'})
WHERE r.relation IN ['combinedFirst', 'combinedSecond']
RETURN r.relation AS role, f.recordId AS finding, f.state AS state
ORDER BY role;

// 3. Read declared and supported requirements together with typed conditions.
MATCH (c:AionSentinelRecord {scopeKey: $scopeKey, kind: 'CombinedAssessment', recordId: $combinedId})
      -[r:AION_SENTINEL_REL]->(j:AionSentinelRecord {scopeKey: $scopeKey, kind: 'JointRequirement'})
      -[:AION_SENTINEL_REL {relation: 'jointCondition'}]->(t:AionSentinelRecord {scopeKey: $scopeKey})
WHERE r.relation IN ['declaredRequirement', 'combinedSupportedBy']
RETURN r.relation AS role, j.recordId AS requirement, t.recordId AS condition, t.state AS state
ORDER BY requirement, role;

// 4. Look up admitted supporting witnesses and their attributed source evidence.
MATCH (j:AionSentinelRecord {scopeKey: $scopeKey, kind: 'JointRequirement'})
      -[:AION_SENTINEL_REL {relation: 'jointHasWitness'}]->(w:AionSentinelRecord {scopeKey: $scopeKey})
      -[:AION_SENTINEL_REL {relation: 'attributedSource'}]->(s:AionSentinelRecord {scopeKey: $scopeKey})
RETURN j.recordId AS requirement, w.recordId AS witness, s.recordId AS evidence
ORDER BY requirement, witness, evidence;

// 5. Inspect exact one-hop proof dependencies for a scoped conclusion or derivation.
MATCH (p:AionSentinelRecord {scopeKey: $scopeKey, key: $proofNodeKey})
      -[r:AION_SENTINEL_REL]->(q:AionSentinelRecord {scopeKey: $scopeKey})
WHERE r.relation IN ['justifiedBy', 'requiresPremise', 'requiresConclusion', 'evidencedBy']
RETURN r.relation AS role, q.kind AS kind, q.recordId AS record, q.state AS state
ORDER BY role, record;

// 6. Read guardrail dependencies at the selected cutoff.
MATCH (g:AionSentinelRecord {scopeKey: $scopeKey, kind: 'Guardrail'})
      -[r:AION_SENTINEL_REL]->(d:AionSentinelRecord {scopeKey: $scopeKey})
WHERE r.relation IN ['affectsDecision', 'protectsAsset', 'reliesOnAcceptedProof']
RETURN g.recordId AS guardrail, g.state AS state, g.catalogChangeId AS proposedChange,
       r.relation AS relation, d.recordId AS dependency
ORDER BY guardrail, relation, dependency;

// 7. Compare the same reviewed receipt under current and historical scopes.
MATCH (a:AionSentinelRecord {kind: 'ReviewedAdmission', recordId: $reviewId})
WHERE a.scopeKey IN [$afterScopeKey, $historicalScopeKey]
OPTIONAL MATCH (a)-[:AION_SENTINEL_REL {relation: 'admittedWitness'}]->(w:AionSentinelRecord)
RETURN a.scopeKey AS scope, a.state AS state, w.recordId AS eligibleWitness
ORDER BY scope;

// 8. Compare combined conclusions at current and historical cutoffs.
MATCH (c:AionSentinelRecord {kind: 'CombinedAssessment', recordId: $combinedId})
WHERE c.scopeKey IN [$afterScopeKey, $historicalScopeKey]
OPTIONAL MATCH (c)-[:AION_SENTINEL_REL {relation: 'combinedConclusion'}]->(p:AionSentinelRecord)
RETURN c.scopeKey AS scope, c.state AS state, p.recordId AS conclusion
ORDER BY scope, conclusion;
