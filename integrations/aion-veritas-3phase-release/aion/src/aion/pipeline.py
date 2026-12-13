"""Development ingestion entry point for source-attributed records."""

from collections.abc import Callable
from typing import TypeVar

from aion.contracts import (
    ClaimRecord,
    EntityRecord,
    EvidenceRecord,
    OntologyDefinition,
    ValidationResult,
)
from aion.store import IdentityConflict, KnowledgeReader, KnowledgeWriter, MemoryKnowledgeStore
from aion.validation.knowledge import SemanticValidator
from aion.validation.results import RecordKind, issue, malformed, parse_payload, result

_Record = TypeVar("_Record", EntityRecord, EvidenceRecord, ClaimRecord)


class KnowledgePipeline:
    def __init__(
        self,
        ontology: OntologyDefinition,
        reader: KnowledgeReader,
        writer: KnowledgeWriter | MemoryKnowledgeStore,
    ):
        self._validator = SemanticValidator(ontology)
        self._reader = reader
        self._writer = writer._writer() if isinstance(writer, MemoryKnowledgeStore) else writer

    def submit_entity(self, payload: str | bytes | EntityRecord) -> ValidationResult:
        try:
            entity = parse_payload(EntityRecord, payload)
        except (ValueError, RecursionError) as error:
            return malformed("entity", error)
        check = self._validator.entity(entity)
        if check.outcome != "valid":
            return check
        return _persist("entity", entity.entity_id, entity, self._writer.put_entity)

    def submit_evidence(self, payload: str | bytes | EvidenceRecord) -> ValidationResult:
        try:
            evidence = parse_payload(EvidenceRecord, payload)
        except (ValueError, RecursionError) as error:
            return malformed("evidence", error)
        return _persist("evidence", evidence.evidence_id, evidence, self._writer.put_evidence)

    def submit_claim(self, payload: str | bytes | ClaimRecord) -> ValidationResult:
        try:
            claim = parse_payload(ClaimRecord, payload)
        except (ValueError, RecursionError) as error:
            return malformed("claim", error)
        if claim.epistemic_status not in {"reported", "hypothetical"}:
            return result(
                "claim",
                claim.claim_id,
                issue(
                    "disallowed_claim_status",
                    "source ingest permits reported or hypothetical claims only",
                    "epistemic_status",
                ),
            )
        if claim.transaction_time.superseded_at is not None:
            return result(
                "claim",
                claim.claim_id,
                issue(
                    "closed_transaction_time",
                    "source ingest requires an open transaction interval",
                    "transaction_time",
                    "superseded_at",
                ),
            )
        check = self._validator.claim(claim, self._reader.snapshot())
        if check.outcome != "valid":
            return check
        return _persist("claim", claim.claim_id, claim, self._writer.put_claim)


def _persist[Record: (EntityRecord, EvidenceRecord, ClaimRecord)](
    kind: RecordKind, record_id: str, record: Record, put: Callable[[Record], None]
) -> ValidationResult:
    try:
        put(record)
    except IdentityConflict as error:
        return result(kind, record_id, issue("identity_conflict", str(error)))
    return result(kind, record_id)
