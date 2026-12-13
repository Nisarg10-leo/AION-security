// Parameters: $applicationId, $txCutoff, $validAt.
// Bounded dependency path to affected package versions (maximum 5 dependency hops).
MATCH path=(app:Application {id: $applicationId})-[:DEPENDS_ON*1..5]->(p:Package)
      -[:HAS_VERSION]->(pv:PackageVersion)<-[a:AFFECTS]-(v:Vulnerability)
WHERE all(dep IN relationships(path) WHERE dep.status = 'accepted'
          AND dep.txFromSeq <= $txCutoff
          AND (dep.validFrom IS NULL OR dep.validFrom <= datetime($validAt))
          AND (properties(dep)['validTo'] IS NULL OR datetime($validAt) < properties(dep)['validTo']))
  AND a.status = 'accepted' AND a.txFromSeq <= $txCutoff
  AND (a.validFrom IS NULL OR a.validFrom <= datetime($validAt))
  AND (properties(a)['validTo'] IS NULL OR datetime($validAt) < properties(a)['validTo'])
RETURN DISTINCT v.cveId AS vulnerabilityId, p.normalizedName AS package,
       pv.version AS affectedVersion,
       [n IN nodes(path) | coalesce(n.name, n.normalizedName, n.version, n.cveId, n.id)] AS path,
       a.evidenceIds AS evidenceIds
ORDER BY vulnerabilityId, package
LIMIT 200
