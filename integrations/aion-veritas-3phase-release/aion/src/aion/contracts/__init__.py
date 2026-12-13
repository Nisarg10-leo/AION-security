"""Public v1 integration contracts."""

from .base import Contract, canonical_json
from .integration import DomainAdapterManifest, ReasoningResult, StructuredTask, ValidationResult
from .knowledge import ClaimRecord, EntityRecord, EvidenceRecord
from .ontology import OntologyDefinition, OntologyMutation

__all__ = [
    "ClaimRecord",
    "Contract",
    "DomainAdapterManifest",
    "EntityRecord",
    "EvidenceRecord",
    "OntologyDefinition",
    "OntologyMutation",
    "ReasoningResult",
    "StructuredTask",
    "ValidationResult",
    "canonical_json",
]
