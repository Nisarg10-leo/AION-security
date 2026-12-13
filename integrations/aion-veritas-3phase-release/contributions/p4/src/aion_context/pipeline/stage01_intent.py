"""Stage 1: Deterministic intent detection across the seven D004-A Person 4 intents."""

from __future__ import annotations

import re

from ..models import IntentMatch

_UNSUPPORTED_OP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "write_or_mutation_operation",
        re.compile(
            r"\b(auto-?remediate|deploy patch|apply patch|modify ontology|delete event|"
            r"approve decision|grant exception|override guardrail|mutate ledger|execute remediation)\b",
            re.I,
        ),
    ),
    (
        "out_of_scope_analysis",
        re.compile(
            r"\b(attack[- ]chain|lateral movement|network reachability|cvss score|penetration test|"
            r"exploit payload|scan live host)\b",
            re.I,
        ),
    ),
)

_INTENT_RULES: dict[str, list[tuple[re.Pattern[str], float, str]]] = {
    "assess_exposure": [
        (re.compile(r"\bassess[_ ]exposure\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\bassess(?:ing)?\b.{0,40}\bexposure\b", re.I), 0.75, "assess_exposure_phrase"),
        (re.compile(r"\bexposure\s+assessment\b", re.I), 0.6, "exposure_assessment_phrase"),
        (re.compile(r"\bexposed\b|\bpotential\s+exposure\b", re.I), 0.5, "exposure_keyword"),
        (re.compile(r"\bsynthetic:veritas:assessment-[a-z0-9-]+\b", re.I), 0.35, "assessment_id_hint"),
    ],
    "assess_risk_decision": [
        (re.compile(r"\bassess[_ ]risk[_ ]decision\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\b(review|assess|evaluate|check)\b.{0,40}\brisk\s+(?:acceptance\s+)?decision\b", re.I), 0.85, "review_risk_decision_phrase"),
        (re.compile(r"\brisk\s+acceptance\b", re.I), 0.55, "risk_acceptance_phrase"),
        (re.compile(r"\bpolicy\b.{0,25}\bdecision\b|\bdecision\b.{0,25}\bpolicy\b", re.I), 0.45, "decision_policy_hint"),
    ],
    "explain_decision_change": [
        (re.compile(r"\bexplain[_ ]decision[_ ]change\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\b(explain|why|what)\b.{0,50}\bdecision\b.{0,40}\b(chang\w*|shift\w*|invalidat\w*|diff\w*)\b", re.I), 0.9, "explain_decision_change_phrase"),
        (re.compile(r"\bdecision\s+change\b|\bchanged\s+between\b", re.I), 0.7, "decision_change_phrase"),
        (re.compile(r"\bbefore_sequence\b", re.I), 0.6, "before_sequence_hint"),
    ],
    "explain_guardrail": [
        (re.compile(r"\bexplain[_ ]guardrail\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\b(explain|inspect|look\s*up|show|describe|why)\b.{0,45}\bguardrail\b", re.I), 0.9, "explain_guardrail_phrase"),
        (re.compile(r"\bguardrail:[0-9a-f]{64}\b", re.I), 0.7, "guardrail_id_present"),
        (re.compile(r"\brevision(?:_fingerprint|\s+digest)?\b.{0,20}\b[0-9a-f]{64}\b", re.I), 0.55, "revision_digest_hint"),
    ],
    "evaluate_proposed_change": [
        (re.compile(r"\bevaluate[_ ](?:proposed[_ ])?change\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\bprevent\s+gate\b|\bci\s+gate\b|\bgate\s+request\b", re.I), 0.85, "prevent_gate_phrase"),
        (re.compile(r"\b(evaluate|check|gate|test|validate)\b.{0,45}\b(proposed\s+change|engineering\s+change|catalog\s+change|change\s+proposal)\b", re.I), 0.85, "proposed_change_phrase"),
        (re.compile(r"\b(would|does)\b.{0,40}\b(omit|remov|disabl|chang|upgrad|renam)\w*\b.{0,40}\b(pass|block|violat|break)\b", re.I), 0.65, "hypothetical_change_gate"),
        (re.compile(r"\bsynthetic:prevent:[a-z0-9-]+\b", re.I), 0.4, "prevent_change_id_hint"),
    ],
    "reconstruct_historical_assessment": [
        (re.compile(r"\breconstruct[_ ]historical[_ ]assessment\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\breconstruct\b.{0,45}\b(history|historical|assessment|decision|state)\b", re.I), 0.9, "reconstruct_history_phrase"),
        (re.compile(r"\b(historical|as\s+of|point[- ]in[- ]time|replay)\b.{0,45}\b(decision|assessment)\b", re.I), 0.75, "historical_decision_phrase"),
        (re.compile(r"\bwhat\s+was\b.{0,40}\bdecision\b.{0,30}\bat\b", re.I), 0.65, "historical_what_was_phrase"),
    ],
    "evaluate_defensive_options": [
        (re.compile(r"\bevaluate[_ ]defensive[_ ]options\b", re.I), 1.0, "explicit_op_name"),
        (re.compile(r"\b(compare|evaluate|rank|select|choose)\b.{0,45}\b(mitigations?|remediations?|defensive\s+options?|options?|counterfactuals?)\b", re.I), 0.9, "compare_mitigations_phrase"),
        (re.compile(r"\b(mitigations?|remediations?)\s+(?:options?|alternatives?|comparison)\b", re.I), 0.8, "mitigation_options_phrase"),
        (re.compile(r"\b(?:max_cost_units|max_downtime_minutes|downtime_model|compatible_pairs)\b", re.I), 0.7, "options_constraint_field"),
        (re.compile(r"\bsynthetic:veritas:option-[a-z0-9-]+\b", re.I), 0.4, "option_id_hint"),
    ],
}


def detect_intent(question: str) -> IntentMatch:
    """Stage 1: Identify one of the seven supported D004-A intents or flag unsupported/unclear intent."""
    text = question.strip()
    if not text:
        return IntentMatch(intent_id=None, confidence=0.0, unsupported_reason="empty_question")

    for code, pattern in _UNSUPPORTED_OP_PATTERNS:
        if pattern.search(text):
            return IntentMatch(
                intent_id=None,
                confidence=0.0,
                matched_signals=[f"unsupported:{code}"],
                unsupported_reason=code,
            )

    scores: dict[str, float] = {}
    signals: dict[str, list[str]] = {}
    for intent_id, rules in _INTENT_RULES.items():
        total = 0.0
        matched: list[str] = []
        for pattern, weight, label in rules:
            if pattern.search(text):
                total += weight
                matched.append(label)
        if total > 0:
            scores[intent_id] = min(1.0, total)
            signals[intent_id] = matched

    if not scores:
        return IntentMatch(
            intent_id=None,
            confidence=0.0,
            matched_signals=[],
            candidate_intents=[],
        )

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    top_intent, top_score = ranked[0]

    # Disambiguate guardrail vs proposed change when guardrail ID/keyword is explicit
    if (
        "explain_guardrail" in scores
        and "evaluate_proposed_change" in scores
        and ("guardrail" in text.lower() or "revision_fingerprint" in text.lower())
    ):
        top_intent, top_score = "explain_guardrail", scores["explain_guardrail"]
    # Disambiguate explain_decision_change vs assess_risk_decision when two cutoffs or change keywords appear
    elif (
        "explain_decision_change" in scores
        and "assess_risk_decision" in scores
        and scores["explain_decision_change"] >= 0.7
    ):
        top_intent, top_score = "explain_decision_change", scores["explain_decision_change"]
    # Disambiguate reconstruct_historical_assessment vs assess_risk_decision when reconstruct/historical is explicit
    elif (
        "reconstruct_historical_assessment" in scores
        and "assess_risk_decision" in scores
        and scores["reconstruct_historical_assessment"] >= 0.75
    ):
        top_intent, top_score = (
            "reconstruct_historical_assessment",
            scores["reconstruct_historical_assessment"],
        )

    # Detect genuine multi-intent ambiguity when two unrelated intents tie closely
    close_candidates = [
        intent
        for intent, score in ranked
        if top_score - score < 0.15 and intent != top_intent
    ]
    if close_candidates and top_score < 0.85:
        return IntentMatch(
            intent_id=None,
            confidence=round(top_score, 3),
            matched_signals=signals[top_intent],
            candidate_intents=[top_intent, *close_candidates],
        )

    return IntentMatch(
        intent_id=top_intent,
        confidence=round(top_score, 3),
        matched_signals=signals[top_intent],
        candidate_intents=[intent for intent, _ in ranked],
    )
