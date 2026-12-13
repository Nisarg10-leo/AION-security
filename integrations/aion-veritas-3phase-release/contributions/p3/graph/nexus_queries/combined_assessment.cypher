// Retrieve the Core-produced NEXUS response separately from its RDF records.
MATCH (result:AionNexusResult {scope:$scope,id:$combined_id})
      -[link:AION_LINK {scope:$scope,role:'request_result_for'}]->
      (assessment:RdfCombinedExposureAssessment {scope:$scope,id:$combined_id})
RETURN result.id AS combined_id,result.status AS core_status,
       result.sequence AS recorded_sequence,result.detail_json AS assessment_result,
       assessment.detail_json AS ontology_record
LIMIT $limit
