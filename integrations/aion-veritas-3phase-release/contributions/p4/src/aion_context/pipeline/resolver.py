"""10-stage deterministic context-engineering resolver orchestrator."""

from __future__ import annotations

from ..catalogue import IntentCatalogue, load_catalogue
from ..models import ResolutionStatus, ResolutionTranscript, ValidationReport
from ..registry import TrustedRegistry
from .stage01_intent import detect_intent
from .stage02_extraction import ExtractorProtocol, extract_slots
from .stage03_entity_resolution import resolve_entities
from .stage04_context_temporal import resolve_context_and_temporal
from .stage05_missing_slots import detect_missing_slots
from .stage06_ambiguity_conflict import detect_ambiguity_and_conflicts
from .stage07_unsupported import detect_unsupported
from .stage08_schema_validation import ContractValidator
from .stage09_request_builder import build_candidate_payload, generate_structured_request
from .stage10_abstention import build_abstention


class ContextResolver:
    """Runs all 10 deterministic pipeline stages to produce a typed request or abstention."""

    def __init__(
        self,
        *,
        registry: TrustedRegistry | None = None,
        catalogue: IntentCatalogue | None = None,
        validator: ContractValidator | None = None,
        extractor: ExtractorProtocol | None = None,
    ) -> None:
        self.registry = registry if registry is not None else TrustedRegistry.from_directory()
        self.catalogue = catalogue if catalogue is not None else load_catalogue()
        self.validator = validator if validator is not None else ContractValidator()
        self.extractor = extractor

    def resolve(self, question: str) -> ResolutionTranscript:
        # Stage 1: Intent detection
        s1_intent = detect_intent(question)

        # Stage 2: Entity, slot, temporal, and constraint extraction
        if self.extractor is not None:
            s2_slots = self.extractor.extract(question, s1_intent.intent_id)
        else:
            s2_slots = extract_slots(question, s1_intent.intent_id)

        # Stage 3: Canonical entity resolution
        s3_entities = resolve_entities(s2_slots, self.registry, s1_intent.intent_id)

        # Stage 4: Context and temporal resolution
        s4_context = resolve_context_and_temporal(
            s1_intent.intent_id, s2_slots, s3_entities, self.registry
        )

        # Stage 5: Missing-slot detection
        s5_missing = detect_missing_slots(
            s1_intent.intent_id, s2_slots, s3_entities, s4_context
        )

        # Stage 6: Ambiguity and conflict detection
        s6_ambig_conflict = detect_ambiguity_and_conflicts(
            question, s1_intent, s2_slots, s3_entities, s4_context, self.registry
        )

        spec = self.catalogue.get(s1_intent.intent_id) if s1_intent.intent_id else None
        target_contract = spec.target_contract if spec else None

        # Stage 7: Unsupported-request detection
        s7_unsupported = detect_unsupported(
            question,
            s1_intent,
            s2_slots,
            s3_entities,
            s4_context,
            self.registry,
            target_contract,
        )

        # Check whether any blocking issue prevents building a valid typed request
        has_blocking_issue = bool(
            s1_intent.intent_id is None
            or s5_missing.missing_slots
            or s6_ambig_conflict.ambiguities
            or s6_ambig_conflict.conflicts
            or s7_unsupported.unsupported
            or s4_context.temporal_issues
        )

        s8_validation = ValidationReport(valid=False, schema_name=None, errors=[])
        s9_request = None
        s10_abstention = None

        if not has_blocking_issue and s1_intent.intent_id is not None:
            contract_ver, target_op, candidate, selector, pins = build_candidate_payload(
                s1_intent.intent_id, s2_slots, s3_entities, s4_context
            )
            # Stage 8: Deterministic schema and type validation
            s8_validation = self.validator.validate(contract_ver, target_op, candidate, selector)
            if s8_validation.valid:
                # Stage 9: Structured request generation
                s9_request = generate_structured_request(
                    contract_ver, target_op, candidate, selector, pins
                )
                return ResolutionTranscript(
                    question=question,
                    status=ResolutionStatus.RESOLVED,
                    stage01_intent=s1_intent,
                    stage02_extraction=s2_slots,
                    stage03_entity_resolution=s3_entities,
                    stage04_context_temporal=s4_context,
                    stage05_missing_slots=s5_missing,
                    stage06_ambiguity_conflict=s6_ambig_conflict,
                    stage07_unsupported=s7_unsupported,
                    stage08_validation=s8_validation,
                    stage09_structured_request=s9_request,
                    stage10_abstention=None,
                    outcome_reason=(
                        f"Resolved intent '{s1_intent.intent_id}' to schema-validated "
                        f"{contract_ver} ({target_op}) request."
                    ),
                )

        # Stage 10: Clarification or abstention
        s10_abstention = build_abstention(
            intent_match=s1_intent,
            context=s4_context,
            missing=s5_missing,
            ambig_conflict=s6_ambig_conflict,
            unsupported=s7_unsupported,
            validation=s8_validation,
        )
        return ResolutionTranscript(
            question=question,
            status=s10_abstention.status,
            stage01_intent=s1_intent,
            stage02_extraction=s2_slots,
            stage03_entity_resolution=s3_entities,
            stage04_context_temporal=s4_context,
            stage05_missing_slots=s5_missing,
            stage06_ambiguity_conflict=s6_ambig_conflict,
            stage07_unsupported=s7_unsupported,
            stage08_validation=s8_validation,
            stage09_structured_request=None,
            stage10_abstention=s10_abstention,
            outcome_reason=f"{s10_abstention.status.value}: {s10_abstention.message}",
        )
