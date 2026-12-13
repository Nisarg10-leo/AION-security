// Query-profiled indexes for the pinned Person 3 read workloads.
// The official scope loader also installs its AionNode uniqueness and lookup schema.
CREATE INDEX p3_repository_scope_id IF NOT EXISTS FOR (n:RdfSoftwareRepository) ON (n.scope, n.id);
CREATE INDEX p3_assertion_scope_id IF NOT EXISTS FOR (n:AionAssertion) ON (n.scope, n.id);
CREATE INDEX p3_evidence_scope_id IF NOT EXISTS FOR (n:AionEvidence) ON (n.scope, n.id);
CREATE INDEX p3_assessment_scope_id IF NOT EXISTS FOR (n:AionAssessment) ON (n.scope, n.id);
CREATE INDEX p3_asset_scope_id IF NOT EXISTS FOR (n:RdfBusinessAsset) ON (n.scope, n.id);
CREATE INDEX p3_decision_scope_id IF NOT EXISTS FOR (n:AionDecision) ON (n.scope, n.id);
CREATE INDEX p3_event_scope_id IF NOT EXISTS FOR (n:AionEvent) ON (n.scope, n.id);
CREATE INDEX p3_decision_change_scope_id IF NOT EXISTS FOR (n:AionDecisionChange) ON (n.scope, n.id);
CREATE INDEX p3_guardrail_scope_id IF NOT EXISTS FOR (n:AionGuardrail) ON (n.scope, n.id);
CREATE INDEX p3_gate_scope_id IF NOT EXISTS FOR (n:AionGate) ON (n.scope, n.id);
