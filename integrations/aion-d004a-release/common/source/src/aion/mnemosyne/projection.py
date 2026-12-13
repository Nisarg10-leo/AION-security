"""Deterministic event application and admission checks for one domain."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from itertools import groupby

from aion.contracts.knowledge import EpistemicStatus
from aion.cortex.contracts import ValidationDecision
from aion.cortex.pipeline import CorpusSnapshot, CortexPipeline
from aion.cortex.provenance import SourceKey, content_digest, source_key
from aion.cortex.registry import OntologyRegistry

from .contracts import (
    ChangeStatus,
    ClaimState,
    CorrectClaim,
    DisagreementState,
    EntityState,
    EvidenceState,
    KnowledgeEvent,
    Operation,
    RecordClaim,
    RecordDisagreement,
    RecordEvidence,
    RegisterEntity,
    RegisterOntology,
    RetractClaim,
    SupersedeClaim,
)
from .time import ExactInterval, IntervalValidity

Key = tuple[str, str]


class TemporalError(ValueError):
    """An invalid or unauthorized temporal operation."""

    def __init__(self, message: str, decision: ValidationDecision | None = None) -> None:
        super().__init__(message)
        self.decision = decision


@dataclass(slots=True)
class Projection:
    domain_id: str
    registry: OntologyRegistry = field(default_factory=OntologyRegistry)
    fingerprints: dict[str, str] = field(default_factory=dict)
    claims: dict[Key, ClaimState] = field(default_factory=dict)
    entities: dict[Key, EntityState] = field(default_factory=dict)
    evidence: dict[Key, EvidenceState] = field(default_factory=dict)
    revised_evidence: set[Key] = field(default_factory=set)
    disagreements: dict[tuple[str, str, str, str], DisagreementState] = field(default_factory=dict)


def operation_version(operation: Operation) -> str:
    if isinstance(operation, RegisterOntology):
        return operation.ontology.definition.version
    return operation.ontology_version


def _event_id(domain_id: str, request_id: str, ordinal: int) -> str:
    return "evt:" + sha256(f"{domain_id}\n{request_id}\n{ordinal}".encode()).hexdigest()


def apply_operations(
    state: Projection,
    request_id: str,
    operations: tuple[Operation, ...],
) -> tuple[KnowledgeEvent, ...]:
    """Apply one commit to a scratch projection. Admissions precede lifecycle operations."""
    prior_claims = set(state.claims)
    prior_evidence = set(state.evidence)
    touched_claims: set[Key] = set()
    claimed_replacements: set[Key] = set()
    pending: dict[int, KnowledgeEvent] = {}
    tiers = (RegisterOntology, RecordEvidence, RegisterEntity, RecordClaim)
    ordered = sorted(
        enumerate(operations),
        key=lambda pair: (
            next(
                (i for i, category in enumerate(tiers) if isinstance(pair[1], category)), len(tiers)
            ),
            pair[0],
        ),
    )
    for ordinal, operation in ordered:
        version = operation_version(operation)
        identifier = _event_id(state.domain_id, request_id, ordinal)
        affected: tuple[str, ...]
        evidence_ids: tuple[str, ...] = ()
        previous_status: EpistemicStatus | None = None
        if isinstance(operation, RegisterOntology):
            if version in state.fingerprints:
                raise TemporalError(f"ontology version already recorded: {version}")
            index = state.registry.register(state.domain_id, operation.ontology)
            state.fingerprints[version] = index.fingerprint
            affected = (version,)
        elif version not in state.fingerprints:
            raise TemporalError(f"ontology version was not registered: {version}")
        elif isinstance(operation, RecordEvidence):
            affected = _admit_evidence(operation, state, prior_evidence)
            evidence_ids = affected
        elif isinstance(operation, RegisterEntity):
            entity_id = operation.entity.record.entity_id
            key = (version, entity_id)
            if key in state.entities:
                raise TemporalError(f"entity ID already recorded: {entity_id}")
            state.entities[key] = EntityState(ontology_version=version, entity=operation.entity)
            affected = (entity_id,)
        elif isinstance(operation, RecordClaim):
            claim = operation.claim
            record = claim.observation.record
            key = (version, record.claim_id)
            if key in state.claims:
                raise TemporalError(f"claim ID already recorded: {record.claim_id}")
            if record.ontology_version != version:
                raise TemporalError("claim payload and event ontology versions differ")
            validity = claim.effective_validity()
            interval = validity.exact() if isinstance(validity, IntervalValidity) else None
            state.claims[key] = ClaimState(
                ontology_version=version,
                claim=claim,
                epistemic_status=record.epistemic_status,
                remaining=(interval,) if interval is not None else None,
            )
            affected = (record.claim_id,)
            evidence_ids = record.evidence_ids
        elif isinstance(operation, RecordDisagreement):
            affected, evidence_ids = _record_disagreement(state, operation, identifier)
        else:
            target_id = (
                operation.previous_id
                if isinstance(operation, (CorrectClaim, SupersedeClaim))
                else operation.claim_id
            )
            key = (version, target_id)
            if key not in prior_claims or key in touched_claims:
                raise TemporalError(
                    "lifecycle operation requires one previously committed, unmodified target per batch"
                )
            touched_claims.add(key)
            if isinstance(operation, (ChangeStatus, RetractClaim)):
                previous_status = state.claims[key].epistemic_status
            affected, evidence_ids = _revise(
                state, key, operation, prior_claims, claimed_replacements
            )
        pending[ordinal] = KnowledgeEvent(
            event_id=identifier,
            ordinal=ordinal,
            ontology_version=version,
            affected_ids=affected,
            evidence_ids=evidence_ids,
            previous_status=previous_status,
            operation=operation,
        )
    return tuple(pending[i] for i in range(len(operations)))


def _admit_evidence(
    operation: RecordEvidence,
    state: Projection,
    prior_evidence: set[Key],
) -> tuple[str, ...]:
    version = operation.ontology_version
    record = operation.evidence.record
    key = (version, record.evidence_id)
    if key in state.evidence:
        raise TemporalError(f"evidence ID already recorded: {record.evidence_id}")
    previous_id = operation.previous_id
    if previous_id is not None:
        older_key = (version, previous_id)
        if older_key not in prior_evidence or older_key in state.revised_evidence:
            raise TemporalError(
                "evidence revision requires a previously committed unrevised evidence ID"
            )
        earlier = state.evidence[older_key].evidence.record
        old_source, new_source = source_key(earlier), source_key(record)
        if old_source[:2] != new_source[:2] or old_source[2] == new_source[2]:
            raise TemporalError(
                "evidence revision requires a new revision of the same source record"
            )
        state.revised_evidence.add(older_key)
    state.evidence[key] = EvidenceState(
        ontology_version=version,
        evidence=operation.evidence,
        source_times=operation.source_times,
        previous_id=previous_id,
    )
    return (record.evidence_id,) if previous_id is None else (previous_id, record.evidence_id)


def _visible(state: Projection, key: Key) -> ClaimState:
    result = state.claims.get(key)
    if result is None or result.remaining == ():
        raise TemporalError(f"claim is absent or already closed: {key[1]}")
    return result


def _record_disagreement(
    state: Projection,
    operation: RecordDisagreement,
    event_id: str,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    version = operation.ontology_version
    left_id, right_id = sorted((operation.left_id, operation.right_id))
    left = _visible(state, (version, left_id)).claim.observation.record
    right = _visible(state, (version, right_id)).claim.observation.record
    key = (version, left_id, right_id, operation.policy_id)
    if (
        left.source_id == right.source_id
        or left.subject_id != right.subject_id
        or left.predicate_id != right.predicate_id
        or left.object == right.object
        or key in state.disagreements
    ):
        raise TemporalError(
            "disagreement requires distinct values from independent sources under one declared policy"
        )
    state.disagreements[key] = DisagreementState(
        ontology_version=version,
        left_id=left_id,
        right_id=right_id,
        policy_id=operation.policy_id,
        event_id=event_id,
    )
    return (left_id, right_id), _combined_evidence(left.evidence_ids, right.evidence_ids)


def _combined_evidence(first: tuple[str, ...], second: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys((*first, *second)))


def _revise(
    state: Projection,
    key: Key,
    operation: CorrectClaim | SupersedeClaim | RetractClaim | ChangeStatus,
    prior_claims: set[Key],
    replacements: set[Key],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    previous = _visible(state, key)
    record = previous.claim.observation.record
    if isinstance(operation, ChangeStatus):
        if (
            previous.epistemic_status not in {"reported", "accepted", "disputed"}
            or operation.status == previous.epistemic_status
        ):
            raise TemporalError("epistemic status transition is not allowed")
        state.claims[key] = previous.model_copy(update={"epistemic_status": operation.status})
        return (key[1],), record.evidence_ids
    if isinstance(operation, RetractClaim):
        state.claims[key] = previous.model_copy(
            update={"epistemic_status": "retracted", "remaining": ()}
        )
        return (key[1],), record.evidence_ids
    successor_key = (key[0], operation.replacement_id)
    successor = _visible(state, successor_key)
    next_record = successor.claim.observation.record
    if successor_key in prior_claims or successor_key in replacements:
        raise TemporalError(
            "replacement must be a new claim in this transaction with one predecessor"
        )
    if (
        next_record.source_id != record.source_id
        or next_record.subject_id != record.subject_id
        or next_record.predicate_id != record.predicate_id
        or next_record.epistemic_status != record.epistemic_status
    ):
        raise TemporalError(
            "replacement must preserve source, subject, predicate and source status"
        )
    if isinstance(operation, CorrectClaim):
        if next_record.source_record_id != record.source_record_id:
            raise TemporalError("correction must keep the original source record ID")
        if source_key(next_record) == source_key(record):
            raise TemporalError("correction requires a distinct source revision")
    windows: tuple[ExactInterval, ...] = ()
    if isinstance(operation, SupersedeClaim):
        if successor.remaining != (operation.scope,):
            raise TemporalError(
                "superseding claim's exact validity must equal its replacement scope"
            )
        windows = _subtract_scope(previous.remaining, operation.scope)
    replacements.add(successor_key)
    state.claims[key] = previous.model_copy(update={"remaining": windows})
    return (key[1], operation.replacement_id), _combined_evidence(
        record.evidence_ids, next_record.evidence_ids
    )


def _subtract_scope(
    windows: tuple[ExactInterval, ...] | None,
    scope: ExactInterval,
) -> tuple[ExactInterval, ...]:
    for index, window in enumerate(windows or ()):
        remainder = window.subtract(scope)
        if remainder is not None and windows is not None:
            return (*windows[:index], *remainder, *windows[index + 1 :])
    raise TemporalError("supersession scope must be within one surviving exact interval")


def validate_admissions(state: Projection, operations: tuple[Operation, ...]) -> None:
    """Check staged historical references and current temporal shape counts via CORTEX."""
    versions = sorted({operation_version(op) for op in operations})
    new_entities: dict[str, set[str]] = defaultdict(set)
    for op in operations:
        if isinstance(op, RegisterEntity):
            new_entities[op.ontology_version].add(op.entity.record.entity_id)
    for version in versions:
        assigned = tuple(item for key, item in state.claims.items() if key[0] == version)
        visible = tuple(item for item in assigned if item.remaining != ())
        evidence = tuple(item.evidence for key, item in state.evidence.items() if key[0] == version)
        entities = tuple(item.entity for key, item in state.entities.items() if key[0] == version)
        validator = CortexPipeline(state.registry, state.domain_id, version, write_token=object())
        decision = validator.validate_projection(
            CorpusSnapshot(evidence, entities, tuple(item.claim.observation for item in assigned)),
            visible_claim_ids=frozenset(item.claim.observation.record.claim_id for item in visible),
            required_entity_ids=frozenset(new_entities[version]),
            temporal_maxima=temporal_maxima(visible),
        )
        if decision.outcome != "VALIDATED":
            codes = ", ".join(sorted({diagnostic.code for diagnostic in decision.diagnostics}))
            raise TemporalError(f"CORTEX {decision.outcome.lower()}: {codes}", decision)

    _check_source_digests(state)


def _check_source_digests(state: Projection) -> None:
    # A source snapshot's bytes are independent of the ontology interpreting them.
    evidence_digests = (
        (
            source_key(item.evidence.record),
            item.evidence.record.source_fingerprint.content_sha256 or content_digest(item.evidence),
        )
        for item in state.evidence.values()
    )
    claim_digests = (
        (
            source_key(item.claim.observation.record),
            item.claim.observation.record.source_fingerprint.content_sha256,
        )
        for item in state.claims.values()
    )
    known: dict[SourceKey, str] = {}
    for identities in (evidence_digests, claim_digests):
        for key, digest in identities:
            if digest is not None and known.setdefault(key, digest) != digest:
                raise TemporalError(
                    "one source revision has different content digests across ontology scopes"
                )


def temporal_maxima(claims: tuple[ClaimState, ...]) -> dict[Key, int]:
    """Sweep simultaneous half-open boundaries and count distinct definite values."""
    counts: dict[Key, Counter[str]] = defaultdict(Counter)
    boundaries: dict[Key, list[tuple[datetime, int, str]]] = defaultdict(list)
    for item in claims:
        record = item.claim.observation.record
        if record.epistemic_status != "reported":
            continue
        key = (record.subject_id, record.predicate_id)
        value = record.object.model_dump_json()
        for window in item.remaining or ():
            if window.start is None:
                counts[key][value] += 1
            else:
                boundaries[key].append((window.start, 1, value))
            if window.end is not None:
                boundaries[key].append((window.end, -1, value))
    maxima: dict[Key, int] = {}
    for key in counts.keys() | boundaries.keys():
        counter = counts[key]
        peak = len(counter)
        for _, simultaneous in groupby(sorted(boundaries[key]), key=lambda point: point[0]):
            for _, delta, value in simultaneous:
                counter[value] += delta
                if not counter[value]:
                    del counter[value]
            peak = max(peak, len(counter))
        maxima[key] = peak
    return maxima
