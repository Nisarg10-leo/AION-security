"""Authorized, audited validation of isolated additive candidates."""

from dataclasses import dataclass
from hashlib import sha256
from threading import Lock
from typing import Protocol

from pydantic import ValidationError

from aion.contracts import OntologyDefinition, OntologyMutation, ValidationResult, canonical_json
from aion.contracts.ontology import AddEntityType, AddPredicate
from aion.store import KnowledgeReader

from .validation.knowledge import SemanticValidator
from .validation.results import issue, malformed, parse_payload, result


def proposal_digest(proposal: OntologyMutation) -> str:
    return sha256(canonical_json(proposal)).hexdigest()


class MutationAuthorizer(Protocol):
    def permits_validation(self, principal_id: str, digest: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class ProposalGrant:
    principal_id: str
    proposal_sha256: str


@dataclass(frozen=True, slots=True)
class StaticMutationAuthorizer:
    grants: frozenset[ProposalGrant]

    def permits_validation(self, principal_id: str, digest: str) -> bool:
        return ProposalGrant(principal_id, digest) in self.grants


@dataclass(frozen=True, slots=True)
class MutationAuditEntry:
    principal_id: str
    active_version: str
    proposal_sha256: str | None
    malformed_payload_sha256: str | None
    decision: ValidationResult
    reasons: tuple[str, ...]


class MutationAudit(Protocol):
    def append(self, entry: MutationAuditEntry) -> None: ...


class MemoryMutationAudit:
    """Ordered local audit log for demonstration and testing."""

    def __init__(self) -> None:
        self._entries: list[MutationAuditEntry] = []
        self._lock = Lock()

    def append(self, entry: MutationAuditEntry) -> None:
        with self._lock:
            self._entries.append(entry)

    def entries(self) -> tuple[MutationAuditEntry, ...]:
        with self._lock:
            return tuple(self._entries)


@dataclass(frozen=True, slots=True)
class CandidateDecision:
    validation: ValidationResult
    candidate: OntologyDefinition | None = None


class CandidateValidator:
    def __init__(
        self,
        active: OntologyDefinition,
        reader: KnowledgeReader,
        authorizer: MutationAuthorizer,
        audit: MutationAudit,
    ) -> None:
        self._active = active
        self._reader = reader
        self._authorizer = authorizer
        self._audit = audit

    def validate(
        self, payload: str | bytes | OntologyMutation, *, principal_id: str
    ) -> CandidateDecision:
        """The calling application supplies an authenticated principal outside the payload."""
        try:
            proposal = parse_payload(OntologyMutation, payload)
        except (ValueError, RecursionError) as error:
            decision = CandidateDecision(malformed("mutation", error))
            raw_bytes = (
                payload.encode("utf-8", errors="surrogatepass")
                if isinstance(payload, str)
                else payload
            )
            raw_digest = sha256(raw_bytes).hexdigest() if isinstance(raw_bytes, bytes) else None
            self._audit.append(
                MutationAuditEntry(
                    principal_id,
                    self._active.version,
                    None,
                    raw_digest,
                    decision.validation,
                    tuple(item.message for item in decision.validation.diagnostics),
                )
            )
            return decision

        digest = proposal_digest(proposal)
        decision = self._assess(proposal, principal_id, digest)
        reasons = tuple(item.message for item in decision.validation.diagnostics)
        if decision.candidate is not None:
            reasons = (
                "Authorized additive declarations and stored-data regression checks passed.",
            )
        self._audit.append(
            MutationAuditEntry(
                principal_id,
                self._active.version,
                digest,
                None,
                decision.validation,
                reasons,
            )
        )
        return decision

    def _assess(
        self, proposal: OntologyMutation, principal_id: str, digest: str
    ) -> CandidateDecision:
        mutation_id = proposal.mutation_id
        if not self._authorizer.permits_validation(principal_id, digest):
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    issue(
                        "unauthorized_mutation",
                        "principal has no grant for this proposal digest",
                    ),
                )
            )
        if proposal.validation_status != "pending" or proposal.approval_status != "pending":
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    issue(
                        "untrusted_mutation_status",
                        "submitted validation and approval statuses must be pending",
                    ),
                )
            )
        if (
            proposal.base_version != self._active.version
            or proposal.proposed_version == self._active.version
        ):
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    issue(
                        "invalid_candidate_version",
                        "proposal must target the active base and name a new version",
                    ),
                )
            )

        types = tuple(op.entity_type for op in proposal.operations if isinstance(op, AddEntityType))
        predicates = tuple(
            op.predicate for op in proposal.operations if isinstance(op, AddPredicate)
        )
        additions = {item.type_id for item in types} | {item.predicate_id for item in predicates}
        protected = {
            self._active.ontology_id,
            self._active.version,
            *(item.type_id for item in self._active.entity_types),
            *(item.predicate_id for item in self._active.predicates),
        }
        if (additions | {proposal.proposed_version}) & protected:
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    issue(
                        "protected_invariant",
                        "proposal reuses a protected ontology identifier",
                        "operations",
                    ),
                )
            )
        if additions != set(proposal.affected_concepts):
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    issue(
                        "affected_concepts_mismatch",
                        "affected concepts must identify exactly the new declarations",
                        "affected_concepts",
                    ),
                )
            )

        view = self._reader.snapshot()
        missing = tuple(
            issue(
                "missing_evidence",
                f"evidence {evidence_id} does not resolve",
                "supporting_evidence_ids",
                index,
            )
            for index, evidence_id in enumerate(proposal.supporting_evidence_ids)
            if view.get_evidence(evidence_id) is None
        )
        if missing:
            return CandidateDecision(result("mutation", mutation_id, *missing))

        try:
            candidate = OntologyDefinition(
                schema_version="1.0",
                ontology_id=self._active.ontology_id,
                version=proposal.proposed_version,
                entity_types=(*self._active.entity_types, *types),
                predicates=(*self._active.predicates, *predicates),
            )
        except ValidationError as error:
            return CandidateDecision(
                result(
                    "mutation",
                    mutation_id,
                    *(
                        issue("invalid_candidate", entry["msg"], "operations")
                        for entry in error.errors(
                            include_input=False, include_context=False, include_url=False
                        )
                    ),
                )
            )

        validator = SemanticValidator(candidate)
        checks = [validator.entity(entity) for entity in view.list_entities()]
        checks.extend(
            validator.claim(claim, view, require_version=False) for claim in view.list_claims()
        )
        regressions = tuple(
            issue("candidate_regression", f"{check.target} {check.record_id}: {diagnostic.message}")
            for check in checks
            for diagnostic in check.diagnostics
        )
        if regressions:
            return CandidateDecision(result("mutation", mutation_id, *regressions))
        return CandidateDecision(result("mutation", mutation_id), candidate)
