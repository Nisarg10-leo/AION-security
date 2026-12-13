// NEXUS results are immutable cutoff snapshots; return states across the
// requested recorded-time interval without recomputing or inferring a status.
MATCH (result:AionNexusResult {id:$combined_id})
WHERE result.sequence >= $from_sequence AND result.sequence <= $to_sequence
RETURN result.id AS combined_id,result.sequence AS recorded_sequence,
       result.status AS core_status,result.detail_json AS core_result,
       result.snapshot_fingerprint AS reasoning_snapshot_fingerprint,
       result.ledger_snapshot_fingerprint AS ledger_snapshot_fingerprint
ORDER BY recorded_sequence
LIMIT $limit
