# Revision and retraction policy

Every source admission gets a stable claim or evidence ID within its domain and ontology version. A recorded ID is immutable. A revision creates a new record and links to the prior one. Evidence revision preserves source identity and original record ID, requires a distinct source revision, and carries a previously committed predecessor. A given evidence revision has at most one explicit successor. Stored claims keep their original citation IDs. Source revision content digests must agree across ontology scopes in one domain where available.

| Operation | Scope and current behavior |
| --- | --- |
| Correction | Same source, original source record, subject and predicate. A distinct source revision supplies a new claim in the same transaction. The previous claim closes in full from the correction commit forward. New validity may be retroactive or may differ from the old validity. |
| Supersession | Same source, subject and predicate. The replacement's exact validity must equal the explicit scope inside one surviving exact interval of the predecessor. Only that scope closes, leaving any left and right residuals visible. |
| Retraction | Closes the named claim's remaining visibility and records the governed status as retracted. No replacement is required. |
| Disagreement | An authorized event names two active independent sources reporting different values for the same subject and predicate, plus a declared policy ID. The event alone does not close or demote either report. |

Each lifecycle transaction uses a committed predecessor, and a newly recorded replacement can have one predecessor. Source report status is immutable. Review can transition reported to accepted or disputed, accepted to disputed, and disputed to accepted. Retraction also handles hypothetical reports. The governed status overlays the original source record. A revised assertion starts with its own reported or hypothetical status. Revisions stay within an explicitly selected ontology version. Each version's interpretations remain separately queryable.

Commit order controls visibility, while validity controls applicability inside a selected transaction view. Adding an observation does not implicitly supersede another. Withdrawals affect only the named claim and retain independent reports, evidence and earlier views. The revision event links are available for future reasoning, and the kernel performs no recursive invalidation of premises or conclusions.
