# Knowledge-state comparison

Call `TemporalStore.diff(before, after)` with a forward pair of transaction cutoffs. The two queries must use identical valid-time, unknown-validity and ontology filters. The diff captures one commit sequence for both endpoints.

- `added_visible` and `removed_visible` report net changes in the selected visible claim identities.
- `changes` records all committed transitions between the endpoints in the chosen ontology scope, including transient changes. This stream identifies registrations, additions, revisions, scoped supersession, retractions, prior and new statuses, disagreements and ontology versions. The same event ID points to the reason, actor, timestamp and evidence dependencies.
- `supporting_evidence_changes` reports predecessor and replacement citation sets where they differ. Each entry names the correction or supersession event.
- Endpoint fingerprints identify both semantic views. The event sequence distinguishes two different histories even when the endpoint claim sets are equal.

A validity filter shapes the visible delta. The event stream continues to describe all interval changes recorded in the selected ontology scope, including transitions outside the queried valid instant. Reasons and dependencies come from the recorded events. The comparator makes no causal inference.

[Recorded diff](../contracts/examples-v3/KnowledgeDiff.json)
