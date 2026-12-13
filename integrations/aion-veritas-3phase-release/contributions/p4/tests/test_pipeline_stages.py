"""Unit tests isolating all 10 resolver pipeline stages and deterministic guardrails."""

from __future__ import annotations

from aion_context.catalogue import IntentCatalogue
from aion_context.models import ExtractedSlots, ResolutionStatus
from aion_context.pipeline.resolver import ContextResolver
from aion_context.pipeline.stage01_intent import detect_intent
from aion_context.pipeline.stage02_extraction import extract_slots
from aion_context.pipeline.stage03_entity_resolution import resolve_entities
from aion_context.pipeline.stage04_context_temporal import resolve_context_and_temporal
from aion_context.pipeline.stage05_missing_slots import detect_missing_slots
from aion_context.pipeline.stage06_ambiguity_conflict import detect_ambiguity_and_conflicts
from aion_context.pipeline.stage07_unsupported import detect_unsupported
from aion_context.pipeline.stage08_schema_validation import ContractValidator
from aion_context.pipeline.stage09_request_builder import (
    build_candidate_payload,
    generate_structured_request,
)
from aion_context.pipeline.stage10_abstention import build_abstention
from aion_context.registry import TrustedRegistry


def test_individual_stages_1_through_9(
    registry: TrustedRegistry, validator: ContractValidator
) -> None:
    q = (
        "Reconstruct historical assessment for synthetic:veritas:decision-checkout "
        "at 2026-02-15T12:00:00Z through sequence 2."
    )
    s1 = detect_intent(q)
    assert s1.intent_id == "reconstruct_historical_assessment"

    s2 = extract_slots(q, s1.intent_id)
    assert s2.decision_refs == ["synthetic:veritas:decision-checkout"]
    assert s2.through_sequence == 2

    s3 = resolve_entities(s2, registry, s1.intent_id)
    assert s3.decision_id == "synthetic:veritas:decision-checkout"

    s4 = resolve_context_and_temporal(s1.intent_id, s2, s3, registry)
    assert s4.valid_at == "2026-02-15T12:00:00Z"
    assert s4.through_sequence == 2

    s5 = detect_missing_slots(s1.intent_id, s2, s3, s4)
    assert s5.missing_slots == []

    s6 = detect_ambiguity_and_conflicts(q, s1, s2, s3, s4, registry)
    assert not s6.ambiguities and not s6.conflicts

    s7 = detect_unsupported(q, s1, s2, s3, s4, registry, "veritas.1")
    assert not s7.unsupported

    ver, op, cand, sel, pins = build_candidate_payload(s1.intent_id, s2, s3, s4)
    s8 = validator.validate(ver, op, cand, sel)
    assert s8.valid is True

    s9 = generate_structured_request(ver, op, cand, sel, pins)
    assert s9.target_op == "reconstruct_historical_assessment"


def test_stage8_rejects_malformed_types_and_extra_fields(validator: ContractValidator) -> None:
    bad_payload = {
        "schema_version": "veritas.1",
        "query": {
            "op": "assess_exposure",
            "assessment_id": "synthetic:veritas:assessment-checkout",
            "scope": {"valid_at": "2026-02-15T12:00:00Z", "through_sequence": "3"},  # str not int
            "unexpected": True,
        },
    }
    report = validator.validate("veritas.1", "assess_exposure", bad_payload)
    assert report.valid is False
    assert report.errors


def test_stage10_abstention_priorities(registry: TrustedRegistry, validator: ContractValidator) -> None:
    q = "Evaluate proposed change synthetic:prevent:unknown-x at 2026-02-15T12:00:00Z sequence 2."
    s1 = detect_intent(q)
    s2 = extract_slots(q, s1.intent_id)
    s3 = resolve_entities(s2, registry, s1.intent_id)
    s4 = resolve_context_and_temporal(s1.intent_id, s2, s3, registry)
    s5 = detect_missing_slots(s1.intent_id, s2, s3, s4)
    s6 = detect_ambiguity_and_conflicts(q, s1, s2, s3, s4, registry)
    s7 = detect_unsupported(q, s1, s2, s3, s4, registry, "prevent.1")
    s8 = validator.validate("prevent.1", "gate", {"schema_version": "prevent.1"})
    s10 = build_abstention(
        intent_match=s1,
        context=s4,
        missing=s5,
        ambig_conflict=s6,
        unsupported=s7,
        validation=s8,
    )
    assert s10.status == ResolutionStatus.ABSTAINED_UNSUPPORTED


def test_pluggable_extractor_cannot_bypass_deterministic_validation(
    registry: TrustedRegistry, catalogue: IntentCatalogue, validator: ContractValidator
) -> None:
    class BadExtractor:
        def extract(self, question: str, intent_id: str | None) -> ExtractedSlots:
            return ExtractedSlots(
                change_refs=["synthetic:prevent:invented-by-llm"],
                timestamps=["2026-02-15T12:00:00Z"],
                through_sequence=2,
            )

    guarded = ContextResolver(
        registry=registry,
        catalogue=catalogue,
        validator=validator,
        extractor=BadExtractor(),
    )
    res = guarded.resolve("Evaluate proposed change invented-by-llm at 2026-02-15T12:00:00Z sequence 2.")
    assert res.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
    assert res.stage09_structured_request is None
