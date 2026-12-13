"""Stage 9: Exact typed structured request generation."""

from __future__ import annotations

from typing import Any

from ..models import (
    ExtractedSlots,
    ResolvedContext,
    ResolvedEntities,
    StructuredOutput,
)


def build_candidate_payload(
    intent_id: str,
    slots: ExtractedSlots,
    entities: ResolvedEntities,
    context: ResolvedContext,
) -> tuple[str, str, dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    """Construct the exact D004-A candidate wire dict prior to Stage 8 validation."""
    scope = {
        "valid_at": context.valid_at,
        "through_sequence": context.through_sequence,
    }
    pins = {
        "policy": context.policy,
        "rule_set_id": context.rule_set_id,
        "rule_version": context.rule_version,
        "rule_pin_fingerprint": context.rule_pin_fingerprint,
        "ontology_version": context.ontology_version,
        "ontology_fingerprint": context.ontology_fingerprint,
    }

    if intent_id == "assess_exposure":
        payload = {
            "schema_version": "veritas.1",
            "query": {
                "op": "assess_exposure",
                "scope": scope,
                "assessment_id": entities.assessment_id,
            },
        }
        return "veritas.1", "assess_exposure", payload, None, pins

    if intent_id == "assess_risk_decision":
        payload = {
            "schema_version": "veritas.1",
            "query": {
                "op": "assess_risk_decision",
                "scope": scope,
                "decision_id": entities.decision_id,
            },
        }
        return "veritas.1", "assess_risk_decision", payload, None, pins

    if intent_id == "explain_decision_change":
        payload = {
            "schema_version": "veritas.1",
            "query": {
                "op": "explain_decision_change",
                "scope": scope,
                "before_sequence": context.before_sequence,
                "decision_id": entities.decision_id,
            },
        }
        return "veritas.1", "explain_decision_change", payload, None, pins

    if intent_id == "reconstruct_historical_assessment":
        payload = {
            "schema_version": "veritas.1",
            "query": {
                "op": "reconstruct_historical_assessment",
                "scope": scope,
                "decision_id": entities.decision_id,
            },
        }
        return "veritas.1", "reconstruct_historical_assessment", payload, None, pins

    if intent_id == "evaluate_defensive_options":
        actions = [
            {
                "option_id": a["option_id"],
                "estimated_cost_units": a["estimated_cost_units"],
                "estimated_downtime_minutes": a["estimated_downtime_minutes"],
            }
            for a in entities.option_actions
        ]
        payload = {
            "schema_version": "veritas.1",
            "query": {
                "op": "evaluate_defensive_options",
                "scope": scope,
                "request": {
                    "actions": actions,
                    "required_assessment_ids": list(entities.assessment_ids_for_options),
                    "max_downtime_minutes": slots.max_downtime_minutes,
                    "max_cost_units": slots.max_cost_units,
                    "downtime_model": slots.downtime_model,
                    "compatible_pairs": [list(p) for p in entities.compatible_pairs],
                },
            },
        }
        return "veritas.1", "evaluate_defensive_options", payload, None, pins

    if intent_id == "evaluate_proposed_change":
        payload = {
            "schema_version": "prevent.1",
            "change_id": entities.change_id,
            "scope": scope,
        }
        return "prevent.1", "gate", payload, None, pins

    if intent_id == "explain_guardrail":
        payload = {
            "schema_version": "dashboard.1",
            "op": "guardrails",
            "change_id": entities.change_id,
            "state": {
                "scenario": "prevent",
                "sequence": context.through_sequence,
            },
        }
        selector = {
            "change_id": entities.change_id,
            "scope": scope,
            "guardrail_id": entities.guardrail_id,
            "revision_fingerprint": entities.revision_fingerprint,
        }
        return "dashboard.1", "guardrails", payload, selector, pins

    raise ValueError(f"Unsupported intent_id for request generation: {intent_id!r}")


def generate_structured_request(
    contract_version: str,
    target_op: str,
    payload: dict[str, Any],
    adapter_selector: dict[str, Any] | None,
    context_pins: dict[str, Any],
) -> StructuredOutput:
    """Stage 9: Package the schema-validated request for downstream execution."""
    return StructuredOutput(
        contract_version=contract_version,
        target_op=target_op,
        payload=payload,
        adapter_selector=adapter_selector,
        context_pins=context_pins,
    )
