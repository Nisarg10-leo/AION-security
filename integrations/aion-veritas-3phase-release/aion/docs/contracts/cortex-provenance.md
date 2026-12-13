# Evidence and provenance

V2 wraps v1 claim and evidence records. It retains source ID, original record ID, supplied snapshot ID and digest, ordered evidence IDs, extraction method, ontology version and recording timestamp. JSON source metadata is retained. Evidence has a source-provided `observed` or `inference` tag. At least one resolved observed item must identify the claim's source record and revision. Other citations may be independently attributed. Inference-only or unrelated evidence produces an explicit quarantine decision.

| Verification axis | Meaning |
| --- | --- |
| Reference | Verified when the ID resolves in the staged or committed corpus. Failed when absent. |
| Integrity | Verified when SHA-256 over supplied original UTF-8 content equals the declared digest. Failed on mismatch. Unverified when either is absent. Not applicable when the evidence reference is unresolved. |
| Authenticity | Always unverified. The implementation performs no signature or source authority checks. |
| Semantic support | Always unverified. Provenance alignment, syntax and content integrity do not establish entailment or truth. |

Record identity is immutable within a kind and domain/version. A source revision key combines the source ID, original record ID and snapshot ID. A digest-only v1 record uses its content address as the revision key and retains its absent snapshot field. Known digests for a key cannot change. Evidence content with no declared digest contributes its computed digest for collision checks, while source integrity remains unverified. A new source snapshot can coexist under a new record ID. Exact canonical replays are idempotent. Independent sources, competing reports and explicit contradictions stay separate.

Accepted ingestion retains each original epistemic status. There is no epistemic promotion, confidence score or status-transition API. The caller receives the reasons for each batch decision and can retain dispositions outside this process.
