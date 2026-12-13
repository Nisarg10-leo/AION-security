"""End-to-end automated verification over the 57-question dataset."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aion_context.pipeline.resolver import ContextResolver
from aion_context.pipeline.stage08_schema_validation import ContractValidator


def _load_dataset() -> list[dict]:
    path = Path(__file__).resolve().parents[1] / "dataset" / "questions.json"
    return json.loads(path.read_text(encoding="utf-8"))


DATASET = _load_dataset()


def test_dataset_has_at_least_50_questions_and_covers_all_intents() -> None:
    assert len(DATASET) >= 50
    resolved_intents = {
        row["expected_intent"] for row in DATASET if row["expected_status"] == "RESOLVED"
    }
    assert len(resolved_intents) == 7


@pytest.mark.parametrize("row", DATASET, ids=[row["id"] for row in DATASET])
def test_dataset_question(
    row: dict, resolver: ContextResolver, validator: ContractValidator
) -> None:
    transcript = resolver.resolve(row["question"])

    assert transcript.status.value == row["expected_status"], (
        f"{row['id']} failed status: {transcript.outcome_reason}"
    )
    assert transcript.stage01_intent.intent_id == row["expected_intent"]

    for slot in row.get("expected_missing_slots", []):
        assert slot in transcript.stage05_missing_slots.missing_slots

    if row["expected_status"] == "RESOLVED":
        assert transcript.stage08_validation.valid is True
        assert transcript.stage09_structured_request is not None
        req = transcript.stage09_structured_request
        assert req.contract_version == row["expected_contract"]
        recheck = validator.validate(
            req.contract_version, req.target_op, req.payload, req.adapter_selector
        )
        assert recheck.valid is True, recheck.errors

        expected_refs = row.get("expected_canonical_refs", {})
        for key, want in expected_refs.items():
            if key in {"assessment_id", "decision_id", "before_sequence"}:
                assert req.payload["query"][key] == want
            elif key == "through_sequence":
                assert req.payload["query"]["scope"]["through_sequence"] == want
            elif key == "valid_at":
                assert req.payload["query"]["scope"]["valid_at"] == want
            elif key == "change_id":
                assert req.payload["change_id"] == want
            elif key == "required_assessment_ids":
                assert req.payload["query"]["request"]["required_assessment_ids"] == want
            elif key == "guardrail_id":
                assert req.adapter_selector is not None
                assert req.adapter_selector["guardrail_id"] == want
            elif key == "revision_fingerprint":
                assert req.adapter_selector is not None
                assert req.adapter_selector["revision_fingerprint"] == want
            elif key == "policy":
                assert req.context_pins["policy"] == want
            elif key == "rule_version":
                assert req.context_pins["rule_version"] == want
            elif key == "release_purl":
                assert transcript.stage03_entity_resolution.release_purl == want
    else:
        assert transcript.stage09_structured_request is None
        assert transcript.stage10_abstention is not None
        for code in row.get("expected_reason_codes", []):
            assert code in transcript.stage10_abstention.reason_codes
