# Temporal derivability and trust policy

The caller supplies a v3 `TemporalQuery` with one explicit ontology version, plus a v4 rule pin. Knowledge, claim admission events and ontology declarations are loaded from the same captured MNEMOSYNE prefix. A version unavailable at that cutoff rejects evaluation. The approved rules must match the exact domain, version and ontology fingerprint. A later correction, evidence item or ontology registration cannot appear in this earlier knowledge prefix.

Rule approval time is not a knowledge event in SYNAPSE. An approved pin reconstructs reasoning under that program. Results declare `pinned_rule_set` rather than representing a historical system belief. A disabled version is a different pin and never retroactively changes an earlier pin. Run historical queries through the reference interface, independent of the current maintenance session.

| Valid-time query | Policy |
| --- | --- |
| Definite point | Use only the eligible MNEMOSYNE point projection, including remaining windows after supersession. |
| Include or only possible | Preserve MNEMOSYNE's explicit unknown-boundary selection. Mark reliance on possible validity as qualified. |
| Omitted point | Use record-visible knowledge and qualify all support as knowledge-only. Such a view makes no claim that premise intervals overlap. Use a valid instant for temporal co-applicability. |

The default policy admits structurally validated `reported` and governed `accepted` base assertions. The stricter `accepted_only` policy excludes reports. Disputed, hypothetical, retracted, superseded outside their remaining scope, and noncommitted assertions do not qualify. The projection never changes the source claim's epistemic status. A result tagged `accepted_definite_path` has at least one finite path using only accepted, definite point premises. Other paths are `policy_qualified`. Neither qualification certifies source authenticity, semantic entailment of a source document, or real-world truth.
