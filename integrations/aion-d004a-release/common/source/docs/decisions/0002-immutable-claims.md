# ADR 0002 · Source-attributed claims and a reference store

Status accepted for GENESIS.

Give entities, evidence and attributed claims independent stable IDs. Serialize records canonically and reject conflicting writes under an existing ID. Keep valid time separate from transaction time and make unknown validity explicit. This preserves contradictory reports and supports evidence citation without treating an assertion as an established fact.

Use storage-independent read and write protocols with a process-local memory adapter for synthetic development. Production persistence belongs to one authoritative adapter. The milestone verifies point-in-time snapshot consistency for the reference store and leaves durable temporal history and retraction propagation to later milestones.
