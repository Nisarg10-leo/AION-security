# Person 4 Question Dataset Design

`dataset/questions.json` contains **57 realistic cybersecurity questions** covering all seven D004-A intents and every required failure/edge mode.

## Coverage Summary

| Category | Count | IDs | What it exercises |
|---|---:|---|---|
| Valid resolved requests | 23 | Q01–Q23 | All 7 intents (`assess_exposure`, `assess_risk_decision`, `explain_decision_change`, `explain_guardrail`, `evaluate_proposed_change`, `reconstruct_historical_assessment`, `evaluate_defensive_options`), direct IDs, 5-tuple lookup, PURL/PEP 503/PEP 440 normalization, timezone offset conversion, unit normalization (hours -> minutes), single-option and multi-option mitigation comparison. |
| Ambiguous identity | 7 | Q24–Q30 | Cross-registry package name (`d001-demo` PyPI vs npm), ambiguous service/decision labels (`payment service`, `payment decision`), multiple configurations (`normal-payment-mode` vs `offline-maintenance`), unpinned version (`latest`), unpinned relative time (`right now`), multi-decision ambiguity. |
| Missing prerequisite | 10 | Q31–Q40 | Missing `through_sequence`, missing `valid_at`, incomplete exposure 5-tuple, missing `policy_rule_version`, missing `before_sequence`, missing `decision_id`, missing `guardrail_id_or_revision`, missing `change_id`. |
| Unsupported proposed change | 3 | Q41–Q43 | Out-of-catalog infrastructure/policy proposals (`disable the WAF`, `synthetic:prevent:outside-catalog`, `upgrade base image to Python 3.13`). |
| Unsupported operation / pin / cutoff | 5 | Q44–Q48 | Out-of-scope write/mutation operations (`auto-remediate`), out-of-scope analysis (`attack-chain`, `CVSS`), unsupported PURL ecosystem (`pkg:maven/...`), unsupported policy/rule pins (`v2`), unavailable ledger cutoff (`sequence 99`). |
| Conflicting reports & attributes | 4 | Q49–Q52 | Contradictory same-scope supplier reports (`affected` vs `not-affected` at sequence 9), conflicting assessment vs deployment attribute, conflicting multiple `valid_at` timestamps, conflicting guardrail ID vs revision digest. |
| Missing business constraints | 3 | Q53–Q55 | Missing budget/downtime/model/compatibility constraints, single-option missing constraints (mandatory even for 1 candidate), missing explicit units on bounds. |
| Invalid / malformed types | 2 | Q56–Q57 | Inverted cutoff ordering (`before_sequence=5 > through_sequence=2`), date-only timestamp lacking time and UTC offset. |
