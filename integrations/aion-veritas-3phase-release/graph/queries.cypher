// Bind $scope to the hash returned by phase-1 projection refresh.
// Run PROFILE with the same binding when measuring locally.
MATCH (i:VeritasInventory {id:$scope})-[:INCLUDES]->(s:Service)
OPTIONAL MATCH (s)-[u:USES]->(p:Package)
RETURN s.local_id AS service, s.asset AS asset, s.iam_role AS iam_role,
       collect(DISTINCT {package:p.name, versions:u.versions}) AS inventory
ORDER BY service;

MATCH (i:VeritasInventory {id:$scope})-[:INCLUDES]->(s:Service)-[r:CAN_REACH]->(t:Service)
WHERE r.scope=$scope AND t.scope=$scope
RETURN s.local_id AS declared_source,t.local_id AS declared_destination
ORDER BY declared_source,declared_destination;

MATCH (:VeritasInventory {id:$scope})-[:CITES]->(r:AdvisoryRevision)-[:REFERS_TO]->(v:Vulnerability)
RETURN v.id AS advisory,r.status AS scope_of_review,r.source_sha256 AS snapshot
ORDER BY advisory;

MATCH (p:Package)-[m:MATCHES_ADVISORY {scope:$scope}]->(r:AdvisoryRevision)-[:REFERS_TO]->(v:Vulnerability)
RETURN p.name AS package,m.version AS version,v.id AS advisory
ORDER BY package,version,advisory LIMIT 250;
