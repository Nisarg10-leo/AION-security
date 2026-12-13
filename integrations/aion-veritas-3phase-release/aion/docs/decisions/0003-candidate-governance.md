# ADR 0003 · Assess additive candidates before activation

Status accepted for GENESIS.

Accept only class and predicate additions and require a trusted principal grant bound to the canonical proposal digest. Build the candidate as a separate immutable ontology and check supporting references, protected identifier collisions, structural coherence and existing stored records before returning. Append each decision and its reasons to the audit port.

Candidate validation grants permission to assess one exact proposal. Production approval, deployment, rollback and durable audit history require a later activation lifecycle. This boundary makes candidate tests reproducible while preserving the original ontology.
