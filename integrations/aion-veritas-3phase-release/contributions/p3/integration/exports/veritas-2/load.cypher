CREATE CONSTRAINT aion_node_key IF NOT EXISTS FOR (n:AionNode) REQUIRE (n.scope, n.node_key) IS UNIQUE;

CREATE INDEX aion_label_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope, n.kind, n.id);

CREATE INDEX aion_status_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope, n.kind, n.status);

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row
MERGE (n:AionNode {scope: row.scope, node_key: row.key})
SET n.kind = row.label, n.id = row.id, n.status = row.status, n.datatype = row.datatype,
    n.value = row.value, n.predicate = row.predicate, n.sequence = toInteger(row.sequence),
    n.detail_json = row.json;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionScope'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionScope;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionAssertion'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionAssertion;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionEvidence'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionEvidence;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionCommit'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionCommit;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionEvent'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionEvent;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionConclusion'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionConclusion;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionDerivation'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionDerivation;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionDecision'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionDecision;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionAssessment'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionAssessment;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionDecisionChange'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionDecisionChange;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionGuardrail'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionGuardrail;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'AionGate'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:AionGate;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfAdvisoryRevision'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfAdvisoryRevision;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfAffectedRange'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfAffectedRange;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfApplicabilityStatement'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfApplicabilityStatement;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfAttackTechnique'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfAttackTechnique;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfBusinessAsset'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfBusinessAsset;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfBusinessConstraint'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfBusinessConstraint;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfClaim'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfClaim;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfConfigurationSetting'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfConfigurationSetting;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfControlEffectivenessEvidence'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfControlEffectivenessEvidence;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfCounterfactualScenario'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfCounterfactualScenario;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfDecisionAssumption'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfDecisionAssumption;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfDependencyOccurrence'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfDependencyOccurrence;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfDeployment'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfDeployment;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfDerivationReference'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfDerivationReference;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfEvidence'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfEvidence;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfEvidenceRequirement'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfEvidenceRequirement;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfExplicitTechniqueAssociation'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfExplicitTechniqueAssociation;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfExposureAssessment'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfExposureAssessment;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfIdentifiedThing'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfIdentifiedThing;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfPackage'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfPackage;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfPackageVersion'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfPackageVersion;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfRangeEvent'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfRangeEvent;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfRemediation'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfRemediation;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfRemediationOption'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfRemediationOption;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfRiskAcceptanceDecision'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfRiskAcceptanceDecision;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSecurityAdvisory'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSecurityAdvisory;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSecurityControl'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSecurityControl;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfService'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfService;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSoftwareComponent'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSoftwareComponent;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSoftwareRepository'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSoftwareRepository;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSource'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSource;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSourceRecord'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSourceRecord;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfSourceSnapshot'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfSourceSnapshot;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfTechniqueRevision'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfTechniqueRevision;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfVulnerability'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfVulnerability;

LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row
WHERE row.label = 'RdfWeakness'
MATCH (n:AionNode {scope: row.scope, node_key: row.key})
SET n:RdfWeakness;

LOAD CSV WITH HEADERS FROM 'file:///edges.csv' AS row
MATCH (left:AionNode {scope: row.scope, node_key: row.from_key})
MATCH (right:AionNode {scope: row.scope, node_key: row.to_key})
MERGE (left)-[e:AION_EDGE {edge_key: row.key}]->(right)
SET e.scope = row.scope, e.predicate = row.predicate, e.assertion_id = row.assertion_id;
