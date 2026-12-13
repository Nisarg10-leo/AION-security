"""Happy-path tests covering all seven D004-A intents and every mandatory slot."""

from __future__ import annotations

from aion_context.models import ResolutionStatus
from aion_context.pipeline.resolver import ContextResolver


def test_intent1_assess_exposure_via_5tuple_and_purl(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Assess exposure for checkout deployment, synthetic:d001:vulnerability, "
        "pkg:pypi/D001_Demo@1.2, critical-payment-data, normal-payment-mode "
        "at 2026-02-15T12:00:00Z through sequence 3."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "assess_exposure"
    assert res.stage08_validation.valid is True
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.payload == {
        "schema_version": "veritas.1",
        "query": {
            "op": "assess_exposure",
            "assessment_id": "synthetic:veritas:assessment-checkout",
            "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": 3},
        },
    }


def test_intent2_assess_risk_decision(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Review risk decision synthetic:veritas:decision-checkout under policy "
        "veritas:scoped-decision:1 and rule version 1 at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "assess_risk_decision"
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.payload == {
        "schema_version": "veritas.1",
        "query": {
            "op": "assess_risk_decision",
            "decision_id": "synthetic:veritas:decision-checkout",
            "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": 3},
        },
    }
    assert res.stage09_structured_request.context_pins["policy"] == "veritas:scoped-decision:1"


def test_intent3_explain_decision_change(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Explain why decision synthetic:veritas:decision-checkout changed from sequence 2 "
        "to sequence 3 at 2026-02-15T12:00:00Z."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "explain_decision_change"
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.payload == {
        "schema_version": "veritas.1",
        "query": {
            "op": "explain_decision_change",
            "decision_id": "synthetic:veritas:decision-checkout",
            "before_sequence": 2,
            "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": 3},
        },
    }


def test_intent4_explain_guardrail_by_id_and_by_revision(resolver: ContextResolver) -> None:
    res_id = resolver.resolve(
        "Explain guardrail guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f "
        "for approved change synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z sequence 2."
    )
    assert res_id.status == ResolutionStatus.RESOLVED
    assert res_id.stage09_structured_request is not None
    assert res_id.stage09_structured_request.contract_version == "dashboard.1"
    assert res_id.stage09_structured_request.payload["op"] == "guardrails"
    assert res_id.stage09_structured_request.adapter_selector is not None
    assert (
        res_id.stage09_structured_request.adapter_selector["guardrail_id"]
        == "guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f"
    )

    res_rev = resolver.resolve(
        "Look up guardrail revision 620d1f6cab489e6dd2d9bf976e8ff856bbee5b61735eafa105f3d6261ecb8cf1 "
        "for remove-checkout-primary at 2026-02-15T12:00:00Z sequence 5."
    )
    assert res_rev.status == ResolutionStatus.RESOLVED
    assert res_rev.stage09_structured_request is not None
    assert (
        res_rev.stage09_structured_request.adapter_selector["revision_fingerprint"]
        == "620d1f6cab489e6dd2d9bf976e8ff856bbee5b61735eafa105f3d6261ecb8cf1"
    )


def test_intent5_evaluate_proposed_change(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Evaluate proposed change synthetic:prevent:remove-checkout-primary "
        "at 2026-02-15T12:00:00Z through sequence 2."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "evaluate_proposed_change"
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.payload == {
        "schema_version": "prevent.1",
        "change_id": "synthetic:prevent:remove-checkout-primary",
        "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": 2},
    }


def test_intent6_reconstruct_historical_assessment(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Reconstruct historical assessment for synthetic:veritas:decision-checkout "
        "as of 2026-02-15T12:00:00Z sequence 2."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "reconstruct_historical_assessment"
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.payload == {
        "schema_version": "veritas.1",
        "query": {
            "op": "reconstruct_historical_assessment",
            "decision_id": "synthetic:veritas:decision-checkout",
            "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": 2},
        },
    }


def test_intent7_evaluate_defensive_options_and_unit_conversion(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Compare mitigations for assessment-checkout at 2026-02-15T12:00:00Z sequence 4 "
        "using option-full-remediation cost 900 units downtime 2 hours, "
        "max cost 1000 units, max downtime 3 hours, serial downtime model."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage01_intent.intent_id == "evaluate_defensive_options"
    assert res.stage09_structured_request is not None
    req = res.stage09_structured_request.payload["query"]["request"]
    assert req["actions"] == [
        {
            "option_id": "synthetic:veritas:option-full-remediation",
            "estimated_cost_units": 900,
            "estimated_downtime_minutes": 120,
        }
    ]
    assert req["max_cost_units"] == 1000
    assert req["max_downtime_minutes"] == 180
    assert req["downtime_model"] == "serial"
