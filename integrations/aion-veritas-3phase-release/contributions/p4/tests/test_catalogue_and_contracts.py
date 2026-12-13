"""Tests for the versioned intent/slot catalogue and authoritative D004-A JSON Schemas."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from aion_context.catalogue import IntentCatalogue

EXPECTED_INTENTS = {
    "assess_exposure",
    "assess_risk_decision",
    "explain_decision_change",
    "explain_guardrail",
    "evaluate_proposed_change",
    "reconstruct_historical_assessment",
    "evaluate_defensive_options",
}


def test_catalogue_contains_exactly_seven_intents(catalogue: IntentCatalogue) -> None:
    assert catalogue.catalogue_version == "person4-d004a.v1"
    assert set(catalogue.intent_ids) == EXPECTED_INTENTS
    assert set(catalogue.edge_case_categories) == {
        "ambiguous_identity",
        "missing_prerequisite",
        "unsupported_proposed_change",
        "conflicting_reports",
        "missing_business_constraints",
    }


def test_every_intent_declares_mandatory_slots_and_target_contract(
    catalogue: IntentCatalogue,
) -> None:
    for intent_id in EXPECTED_INTENTS:
        spec = catalogue.get(intent_id)
        assert spec is not None
        assert spec.target_contract in {"veritas.1", "prevent.1", "dashboard.1"}
        assert spec.mandatory_slots
        assert spec.abstention_conditions


def test_all_vendored_d004a_schemas_are_valid_draft_2020_12(project_root: Path) -> None:
    contracts_dir = project_root / "contracts"
    schema_files = sorted(contracts_dir.glob("*.schema.json"))
    assert len(schema_files) == 9
    for path in schema_files:
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
