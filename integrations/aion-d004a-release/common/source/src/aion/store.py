"""Storage boundary and an append-only, process-local reference adapter."""

from collections.abc import Mapping
from dataclasses import dataclass
from threading import Lock
from types import MappingProxyType
from typing import Protocol, TypeVar

from aion.contracts import ClaimRecord, EntityRecord, EvidenceRecord, canonical_json


class KnowledgeView(Protocol):
    """Read a consistent point-in-time view without mutation methods."""

    def get_entity(self, entity_id: str) -> EntityRecord | None: ...
    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None: ...
    def get_claim(self, claim_id: str) -> ClaimRecord | None: ...
    def list_entities(self) -> tuple[EntityRecord, ...]: ...
    def list_claims(self, *, subject_id: str | None = None) -> tuple[ClaimRecord, ...]: ...


class KnowledgeReader(Protocol):
    def snapshot(self) -> KnowledgeView: ...


class IdentityConflict(ValueError):
    """A different immutable record already uses the identifier."""


class KnowledgeWriter(Protocol):
    """Trusted persistence port. Each put is atomic and equality-checked."""

    def put_evidence(self, record: EvidenceRecord) -> None: ...
    def put_entity(self, record: EntityRecord) -> None: ...
    def put_claim(self, record: ClaimRecord) -> None: ...


@dataclass(frozen=True, slots=True)
class _Snapshot:
    entities: Mapping[str, EntityRecord]
    evidence: Mapping[str, EvidenceRecord]
    claims: Mapping[str, ClaimRecord]

    def get_entity(self, entity_id: str) -> EntityRecord | None:
        return self.entities.get(entity_id)

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        return self.evidence.get(evidence_id)

    def get_claim(self, claim_id: str) -> ClaimRecord | None:
        return self.claims.get(claim_id)

    def list_entities(self) -> tuple[EntityRecord, ...]:
        return tuple(self.entities[key] for key in sorted(self.entities))

    def list_claims(self, *, subject_id: str | None = None) -> tuple[ClaimRecord, ...]:
        return tuple(
            self.claims[key]
            for key in sorted(self.claims)
            if subject_id is None or self.claims[key].subject_id == subject_id
        )


_Record = TypeVar("_Record", EntityRecord, EvidenceRecord, ClaimRecord)


def _put[Record: (EntityRecord, EvidenceRecord, ClaimRecord)](
    records: dict[str, Record], record_id: str, record: Record
) -> None:
    prior = records.get(record_id)
    if prior is None:
        records[record_id] = record
    elif canonical_json(prior) != canonical_json(record):
        raise IdentityConflict(f"record {record_id} already has different canonical content")


class MemoryKnowledgeStore:
    """Local development adapter without durable history or multi-record transactions."""

    def __init__(self) -> None:
        self._entities: dict[str, EntityRecord] = {}
        self._evidence: dict[str, EvidenceRecord] = {}
        self._claims: dict[str, ClaimRecord] = {}
        self._lock = Lock()

    def snapshot(self) -> KnowledgeView:
        with self._lock:
            return _Snapshot(
                MappingProxyType(self._entities.copy()),
                MappingProxyType(self._evidence.copy()),
                MappingProxyType(self._claims.copy()),
            )

    def _writer(self) -> KnowledgeWriter:
        return _MemoryWriter(self)


class _MemoryWriter:
    """Reference persistence capability for trusted pipeline composition."""

    def __init__(self, store: MemoryKnowledgeStore) -> None:
        self._store = store

    def put_entity(self, record: EntityRecord) -> None:
        with self._store._lock:
            _put(self._store._entities, record.entity_id, record)

    def put_evidence(self, record: EvidenceRecord) -> None:
        with self._store._lock:
            _put(self._store._evidence, record.evidence_id, record)

    def put_claim(self, record: ClaimRecord) -> None:
        with self._store._lock:
            _put(self._store._claims, record.claim_id, record)
