"""Tests verifying persisted transcripts and all 7 valid structured request examples."""

from __future__ import annotations

import json
from pathlib import Path

from aion_context.pipeline.resolver import ContextResolver
from aion_context.pipeline.stage08_schema_validation import ContractValidator


def test_persisted_transcripts_match_live_resolver_execution(
    project_root: Path, resolver: ContextResolver
) -> None:
    rows = json.loads((project_root / "transcripts" / "transcripts.json").read_text(encoding="utf-8"))
    assert len(rows) == 12
    ids = {row["transcript_id"] for row in rows}
    assert {
        "T01_assess_exposure",
        "T02_assess_risk_decision",
        "T03_explain_decision_change",
        "T04_explain_guardrail",
        "T05_evaluate_proposed_change",
        "T06_reconstruct_historical_assessment",
        "T07_evaluate_defensive_options",
        "E01_ambiguous_identity",
        "E02_missing_prerequisite",
        "E03_unsupported_proposed_change",
        "E04_conflicting_reports",
        "E05_missing_business_constraints",
    } <= ids

    for entry in rows:
        expected = entry["transcript"]
        live = resolver.resolve(expected["question"]).model_dump(mode="json")
        assert live == expected, f"Transcript {entry['transcript_id']} drifted from live resolver"


def test_all_seven_valid_request_examples_conform_to_d004a_schemas(
    project_root: Path, validator: ContractValidator
) -> None:
    examples_dir = project_root / "examples" / "valid_requests"
    files = sorted(examples_dir.glob("*.json"))
    assert len(files) == 7
    for path in files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        version = payload["schema_version"]
        if version == "veritas.1":
            op = payload["query"]["op"]
        elif version == "prevent.1":
            op = "gate"
        else:
            op = payload["op"]
        report = validator.validate(version, op, payload)
        assert report.valid is True, f"{path.name}: {report.errors}"
