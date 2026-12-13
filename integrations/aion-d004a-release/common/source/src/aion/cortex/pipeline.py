"""One atomic, domain/version-scoped, validated ingestion path."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from threading import Lock
from types import MappingProxyType
from typing import TypedDict, Unpack

from aion.contracts import ClaimRecord, EvidenceRecord, canonical_json
from aion.contracts.base import Model
from aion.contracts.knowledge import EntityReference
from aion.contracts.ontology import ObjectPredicate

from .contracts import (
    ClaimInput,
    Code,
    CortexOntology,
    EntityInput,
    EvidenceInput,
    IngestionBatch,
    Target,
    ValidationDecision,
)
from .decisions import Trace
from .limits import MAX_CORPUS_BYTES, MAX_SNAPSHOT_RECORDS, LimitExceeded
from .ontology import ProfileError
from .provenance import SourceKey, content_digest, source_key, verify, verify_claim
from .registry import OntologyIndex, OntologyRegistry, compare, index_ontology


@dataclass(frozen=True, slots=True)
class GapReview:
    """A trusted, ontology-specific hypothesis for one exact missing signature."""

    predicate_id: str
    domain: str
    range: str
    evidence_id: str


@dataclass(slots=True)
class _Corpus:
    evidence: dict[str, EvidenceInput] = field(default_factory=dict)
    entities: dict[str, EntityInput] = field(default_factory=dict)
    claims: dict[str, ClaimInput] = field(default_factory=dict)
    digests: dict[SourceKey, str] = field(default_factory=dict)
    bytes_used: int = 0

    def staged(self) -> "_Corpus":
        return _Corpus(
            self.evidence.copy(),
            self.entities.copy(),
            self.claims.copy(),
            self.digests.copy(),
            self.bytes_used,
        )


@dataclass(frozen=True, slots=True)
class CorpusSnapshot:
    evidence: tuple[EvidenceInput, ...]
    entities: tuple[EntityInput, ...]
    claims: tuple[ClaimInput, ...]


class CortexPipeline:
    def __init__(
        self,
        registry: OntologyRegistry,
        domain_id: str,
        version: str,
        *,
        write_token: object,
        mappings: Mapping[str, tuple[str, ...]] | None = None,
        gap_reviews: tuple[GapReview, ...] = (),
    ):
        self._domain_id = domain_id
        self._index = registry.resolve(domain_id, version)
        self._write_token = write_token
        self._mappings = MappingProxyType({k: tuple(v) for k, v in (mappings or {}).items()})
        self._gap_reviews = gap_reviews
        self._corpus = _Corpus()
        self._lock = Lock()

    @property
    def ontology_fingerprint(self) -> str:
        return self._index.fingerprint

    def snapshot(self) -> CorpusSnapshot:
        with self._lock:
            return CorpusSnapshot(
                tuple(
                    item.model_copy(deep=True) for _, item in sorted(self._corpus.evidence.items())
                ),
                tuple(
                    item.model_copy(deep=True) for _, item in sorted(self._corpus.entities.items())
                ),
                tuple(
                    item.model_copy(deep=True) for _, item in sorted(self._corpus.claims.items())
                ),
            )

    def ingest(self, data: str | bytes, *, write_token: object) -> ValidationDecision:
        if write_token is not self._write_token:
            trace = self._trace()
            trace.problem(
                "unauthorized",
                "no authorized ingestion capability",
                "use a trusted ingestion caller",
            )
            return trace.decision()
        with self._lock:
            decision, staged = self._assess(data)
            if decision.outcome == "VALIDATED":
                self._corpus = staged
            return decision

    def validate(self, data: str | bytes) -> ValidationDecision:
        with self._lock:
            return self._assess(data)[0]

    def validate_projection(
        self,
        snapshot: CorpusSnapshot,
        *,
        visible_claim_ids: frozenset[str],
        required_entity_ids: frozenset[str],
        temporal_maxima: Mapping[tuple[str, str], int],
    ) -> ValidationDecision:
        """Validate a detached temporal projection without reading or writing this pipeline's state.

        Archived records can resolve references and still undergo structural validation.
        Shape maxima count visible reports, and minima apply when an entity is admitted.
        """
        trace = self._trace()
        staged = _Corpus()
        self._stage(snapshot, staged, trace)
        if (
            len(staged.claims) + len(staged.entities) + len(staged.evidence) > MAX_SNAPSHOT_RECORDS
            or staged.bytes_used > MAX_CORPUS_BYTES
        ):
            trace.problem(
                "input_limit", "reference corpus exceeds its record budget", "use a smaller corpus"
            )
        if not trace.diagnostics:
            _check_constraints(
                staged,
                self._index,
                trace,
                visible_claim_ids=visible_claim_ids,
                required_entity_ids=required_entity_ids,
                temporal_maxima=temporal_maxima,
            )
        else:
            trace.step(
                "constraints",
                "batch",
                None,
                0,
                omitted="record checks must pass before counting values",
            )
        return trace.decision()

    def _trace(self, index: OntologyIndex | None = None) -> Trace:
        current = index or self._index
        return Trace(self._domain_id, current.ontology.definition.version, current.fingerprint)

    def _assess(self, data: str | bytes) -> tuple[ValidationDecision, _Corpus]:
        trace = self._trace()
        try:
            batch = IngestionBatch.from_json(data)
            canonical_json(batch)  # Reject numbers with no finite canonical JSON representation.
        except (ValueError, RecursionError, TypeError) as error:
            code: Code = "input_limit" if isinstance(error, LimitExceeded) else "invalid_contract"
            trace.problem(
                code, _error_message(error), "correct the v2 batch and its nested v1 records"
            )
            trace.step("contract", "batch", None, 0)
            return trace.decision(), self._corpus
        trace.step("contract", "batch", None, 0)
        if batch.ontology_version != trace.version:
            trace.problem(
                "ontology_version_mismatch",
                "batch does not name the selected ontology version",
                "select the registered domain and version",
            )
            trace.step("version", "batch", None, 0)
            return trace.decision(), self._corpus
        trace.step("version", "batch", None, 0)
        staged = self._corpus.staged()
        self._stage(CorpusSnapshot(batch.evidence, batch.entities, batch.claims), staged, trace)
        if (
            len(staged.claims) + len(staged.entities) + len(staged.evidence) > MAX_SNAPSHOT_RECORDS
            or staged.bytes_used > MAX_CORPUS_BYTES
        ):
            trace.problem(
                "input_limit", "reference corpus exceeds its record budget", "use a smaller corpus"
            )
        if not trace.diagnostics:
            _check_constraints(staged, self._index, trace)
        else:
            trace.step(
                "constraints",
                "batch",
                None,
                0,
                omitted="record checks must pass before counting values",
            )
        return trace.decision(), staged

    def _stage(self, batch: CorpusSnapshot, corpus: _Corpus, trace: Trace) -> None:
        for entry in batch.evidence:
            record = entry.record
            record_id = record.evidence_id
            start = trace.position
            corpus.bytes_used += _stage_record(corpus.evidence, record_id, entry, "evidence", trace)
            _stage_digest(
                record, corpus.digests, "evidence", record_id, trace, actual=content_digest(entry)
            )
            trace.step("identity", "evidence", record_id, start)
            start = trace.position
            verification = verify(entry)
            trace.observe_evidence(verification)
            if verification.integrity == "failed":
                trace.problem(
                    "digest_mismatch",
                    "supplied content differs from the evidence digest",
                    "correct the original content or declared digest",
                    target="evidence",
                    record_id=record_id,
                    evidence_ids=(record_id,),
                )
            trace.step("evidence", "evidence", record_id, start)

        for entity_entry in batch.entities:
            record_id = entity_entry.record.entity_id
            start = trace.position
            corpus.bytes_used += _stage_record(
                corpus.entities, record_id, entity_entry, "entity", trace
            )
            trace.step("identity", "entity", record_id, start)
            start = trace.position
            _check_entity(entity_entry, self._index, trace, self._mappings)
            trace.step("semantics", "entity", record_id, start)

        claim_checks: list[tuple[ClaimInput, bool]] = []
        for claim_entry in batch.claims:
            claim = claim_entry.record
            start = trace.position
            corpus.bytes_used += _stage_record(
                corpus.claims, claim.claim_id, claim_entry, "claim", trace
            )
            _stage_digest(claim, corpus.digests, "claim", claim.claim_id, trace)
            identity_ok = trace.position == start
            trace.step("identity", "claim", claim.claim_id, start)
            start = trace.position
            if claim.ontology_version != trace.version:
                _claim_problem(
                    trace,
                    claim,
                    "ontology_version_mismatch",
                    "claim version differs from the batch",
                    "correct the claim version",
                )
            trace.step("version", "claim", claim.claim_id, start)
            claim_checks.append((claim_entry, identity_ok and trace.position == start))

        for claim_entry, eligible in claim_checks:
            self._check_claim(claim_entry.record, corpus, trace, eligible)

    def _check_claim(
        self, claim: ClaimRecord, corpus: _Corpus, trace: Trace, eligible: bool
    ) -> None:
        start = trace.position
        if claim.epistemic_status not in {"reported", "hypothetical"}:
            _claim_problem(
                trace,
                claim,
                "disallowed_status",
                "ingestion permits reported or hypothetical assertions",
                "submit the original source assertion",
            )
        if claim.transaction_time.superseded_at is not None:
            _claim_problem(
                trace,
                claim,
                "closed_transaction_time",
                "ingestion requires open transaction time",
                "submit the current source record",
            )
        trace.step("contract", "claim", claim.claim_id, start)
        prerequisite_start = start
        start = trace.position
        subject_types, object_types = _resolve(claim, corpus, self._index, trace)
        trace.step("references", "claim", claim.claim_id, start)
        start = trace.position
        trace.claim_evidence[claim.claim_id] = claim.evidence_ids
        matched = verify_claim(claim, corpus.evidence, trace)
        trace.step("evidence", "claim", claim.claim_id, start)
        start = trace.position
        if eligible and claim.ontology_version == trace.version:
            self._check_predicate(
                claim,
                subject_types,
                object_types,
                matched,
                trace,
                review_allowed=prerequisite_start == start,
            )
            trace.step("semantics", "claim", claim.claim_id, start)
        else:
            trace.step(
                "semantics",
                "claim",
                claim.claim_id,
                start,
                omitted="identity and version must match before interpreting a claim",
            )

    def _check_predicate(
        self,
        claim: ClaimRecord,
        subjects: frozenset[str],
        objects: frozenset[str],
        matched: frozenset[str],
        trace: Trace,
        *,
        review_allowed: bool,
    ) -> None:
        predicate = self._index.predicates.get(claim.predicate_id)
        if predicate is None:
            if claim.predicate_id in self._index.ancestors:
                _claim_problem(
                    trace,
                    claim,
                    "invalid_domain_range",
                    "a class was used as a predicate",
                    "supply a predicate IRI",
                    concept_id=claim.predicate_id,
                )
                return
            aliases = (
                set(self._mappings.get(claim.predicate_id, ())) & self._index.predicates.keys()
            )
            if len(aliases) > 1:
                _claim_problem(
                    trace,
                    claim,
                    "ambiguous_mapping",
                    "multiple registered predicates match the source mapping",
                    "resolve the source mapping",
                    quarantine=True,
                    concept_id=claim.predicate_id,
                )
                return
            _claim_problem(
                trace,
                claim,
                "unknown_predicate",
                "predicate is undeclared in this ontology version",
                "check the source mapping and existing vocabulary",
                quarantine=True,
                concept_id=claim.predicate_id,
            )
            if (
                review_allowed
                and not aliases
                and any(
                    review.predicate_id == claim.predicate_id
                    and review.domain in subjects
                    and review.range in objects
                    and review.evidence_id in matched
                    and trace.evidence[review.evidence_id].integrity == "verified"
                    for review in self._gap_reviews
                )
            ):
                _claim_problem(
                    trace,
                    claim,
                    "suspected_representation_gap",
                    "verified observed content and resolved types match a configured gap review",
                    "review the candidate extension with the domain owner",
                    quarantine=True,
                    concept_id=claim.predicate_id,
                    consider_extension=True,
                )
            return
        object_is_entity = isinstance(claim.object, EntityReference)
        if (
            (bool(subjects) and predicate.domain not in subjects)
            or object_is_entity != isinstance(predicate, ObjectPredicate)
            or (bool(objects) and predicate.range not in objects)
        ):
            _claim_problem(
                trace,
                claim,
                "invalid_domain_range",
                "subject type, object type or datatype violates the predicate declaration",
                "correct the resolved types or predicate mapping",
                concept_id=claim.predicate_id,
            )

    def assess_candidate(
        self, candidate: CortexOntology, *, write_token: object
    ) -> ValidationDecision:
        """Check an isolated snapshot against protected rules and the committed corpus."""
        trace = self._trace()
        if write_token is not self._write_token:
            trace.problem(
                "unauthorized",
                "no authorized candidate assessment capability",
                "use a trusted reviewer",
                target="ontology",
            )
            return trace.decision()
        try:
            trial = index_ontology(candidate)
        except (ValueError, RecursionError) as error:
            code = error.code if isinstance(error, ProfileError) else "invalid_ontology"
            trace.problem(
                code, _error_message(error), "correct the candidate ontology", target="ontology"
            )
            trace.step("contract", "ontology", None, 0)
            return trace.decision()
        trace = self._trace(trial)
        trace.step("contract", "ontology", None, 0)
        base = self._index
        c, b = trial.ontology.definition, base.ontology.definition
        if (
            c.ontology_id != b.ontology_id
            or trial.ontology.namespace != base.ontology.namespace
            or c.version == b.version
        ):
            trace.problem(
                "ontology_version_mismatch",
                "candidate must keep the ontology identity and name a new version",
                "supply a new snapshot for this ontology",
                target="ontology",
            )
        trace.step("version", "ontology", None, 0)
        start = trace.position
        for concept in compare(base, trial).protected_violations:
            trace.problem(
                "protected_constraint",
                "candidate changes a protected definition or constraint",
                "preserve the protected base",
                target="ontology",
                concept_id=concept,
            )
        trace.step("constraints", "ontology", None, start)
        if trace.diagnostics:
            return trace.decision()
        with self._lock:
            for entity in self._corpus.entities.values():
                start = trace.position
                _check_entity(entity, trial, trace, {})
                trace.step("semantics", "entity", entity.record.entity_id, start)
            for entry in self._corpus.claims.values():
                claim = entry.record
                start = trace.position
                subjects, objects = _resolve(claim, self._corpus, trial, trace)
                predicate = trial.predicates.get(claim.predicate_id)
                if (
                    predicate is None
                    or predicate.domain not in subjects
                    or predicate.range not in objects
                    or (
                        isinstance(predicate, ObjectPredicate)
                        != isinstance(claim.object, EntityReference)
                    )
                ):
                    _claim_problem(
                        trace,
                        claim,
                        "invalid_domain_range",
                        "committed assertion is incompatible with the candidate",
                        "retain its supported semantic signature",
                        concept_id=claim.predicate_id,
                    )
                trace.step("semantics", "claim", claim.claim_id, start)
            if not trace.diagnostics:
                _check_constraints(self._corpus, trial, trace)
        return trace.decision()


def _stage_record[T: Model](
    staged: dict[str, T],
    key: str,
    value: T,
    target: Target,
    trace: Trace,
) -> int:
    prior = staged.get(key)
    if prior is None:
        staged[key] = value
        return len(_canonical_model(value).encode("utf-8"))
    elif _canonical_model(prior) != _canonical_model(value):
        trace.problem(
            "identity_conflict",
            "record ID already denotes different canonical content",
            "use a new record ID for the changed revision",
            target=target,
            record_id=key,
            evidence_ids=value.record.evidence_ids
            if isinstance(value, ClaimInput)
            else (key,)
            if isinstance(value, EvidenceInput)
            else (),
        )
    return 0


def _canonical_model(value: Model) -> str:
    return json.dumps(
        value.model_dump(mode="json"),
        sort_keys=True,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
    )


def _stage_digest(
    record: ClaimRecord | EvidenceRecord,
    digests: dict[SourceKey, str],
    target: Target,
    key: str,
    trace: Trace,
    *,
    actual: str | None = None,
) -> None:
    digest = record.source_fingerprint.content_sha256 or actual
    if digest is not None and digests.setdefault(source_key(record), digest) != digest:
        trace.problem(
            "source_fingerprint_conflict",
            "source record and snapshot already identify a different digest",
            "use the correct source revision",
            target=target,
            record_id=key,
            evidence_ids=record.evidence_ids if isinstance(record, ClaimRecord) else (key,),
        )


def _check_entity(
    entry: EntityInput, index: OntologyIndex, trace: Trace, mappings: Mapping[str, tuple[str, ...]]
) -> None:
    record = entry.record
    types = (record.type_id, *entry.additional_types)
    for class_id in sorted(set(types) - index.ancestors.keys()):
        if class_id in index.predicates:
            trace.problem(
                "invalid_domain_range",
                "a predicate was used as a class",
                "supply a class IRI",
                target="entity",
                record_id=record.entity_id,
                concept_id=class_id,
            )
            continue
        matches = set(mappings.get(class_id, ())) & index.ancestors.keys()
        trace.problem(
            "ambiguous_mapping" if len(matches) > 1 else "unknown_entity_type",
            "entity class is unresolved in this vocabulary",
            "review the source class mapping",
            target="entity",
            record_id=record.entity_id,
            concept_id=class_id,
            quarantine=True,
        )
    for pair in index.disjoint_for(index.types_of(types)):
        trace.problem(
            "disjoint_classes",
            f"entity combines disjoint classes {pair.left} and {pair.right}",
            "correct the asserted entity classifications",
            target="entity",
            record_id=record.entity_id,
            concept_id=pair.left,
        )


def _resolve(
    claim: ClaimRecord,
    corpus: _Corpus,
    index: OntologyIndex,
    trace: Trace,
) -> tuple[frozenset[str], frozenset[str]]:
    def entity(entity_id: str, position: str) -> frozenset[str]:
        found = corpus.entities.get(entity_id)
        if found is None:
            _claim_problem(
                trace,
                claim,
                "unresolved_entity",
                f"{position} entity {entity_id} is unresolved",
                "supply or resolve the referenced entity",
                quarantine=True,
                path=(position,),
            )
            return frozenset()
        declared = (found.record.type_id, *found.additional_types)
        lineage = index.types_of(declared)
        if set(declared) - index.ancestors.keys() or index.disjoint_for(lineage):
            _claim_problem(
                trace,
                claim,
                "unresolved_entity",
                f"{position} entity has unresolved or incompatible classes",
                "correct the referenced entity",
                quarantine=True,
                path=(position,),
            )
            return frozenset()
        return lineage

    for link in (*claim.derivation_ids, *claim.contradiction_ids):
        if link not in corpus.claims:
            _claim_problem(
                trace,
                claim,
                "unresolved_claim",
                f"claim reference {link} is unresolved",
                "supply the linked assertion",
                quarantine=True,
            )
    return entity(claim.subject_id, "subject_id"), (
        entity(claim.object.entity_id, "object")
        if isinstance(claim.object, EntityReference)
        else frozenset({claim.object.datatype})
    )


def _check_constraints(
    corpus: _Corpus,
    index: OntologyIndex,
    trace: Trace,
    *,
    visible_claim_ids: frozenset[str] | None = None,
    required_entity_ids: frozenset[str] | None = None,
    temporal_maxima: Mapping[tuple[str, str], int] | None = None,
) -> None:
    values: dict[tuple[str, str], set[str]] = {}
    supporting: dict[tuple[str, str], set[str]] = {}
    for item in corpus.claims.values():
        claim = item.record
        if claim.epistemic_status == "reported" and (
            visible_claim_ids is None or claim.claim_id in visible_claim_ids
        ):
            key = (claim.subject_id, claim.predicate_id)
            values.setdefault(key, set()).add(_canonical_model(claim.object))
            supporting.setdefault(key, set()).update(claim.evidence_ids)
    start = trace.position
    for entity_id, entity in sorted(corpus.entities.items()):
        for rule in index.constraints_for(
            index.types_of((entity.record.type_id, *entity.additional_types))
        ):
            key = (entity_id, rule.predicate_id)
            count = len(values.get(key, ()))
            if (
                (required_entity_ids is None or entity_id in required_entity_ids)
                and rule.minimum is not None
                and count < rule.minimum
            ):
                trace.problem(
                    "missing_required_property",
                    f"requires {rule.minimum} distinct reported values, found {count}",
                    "supply a complete source-backed batch",
                    target="entity",
                    record_id=entity_id,
                    concept_id=rule.predicate_id,
                    evidence_ids=tuple(sorted(supporting.get(key, ()))),
                    quarantine=True,
                )
            peak = count if temporal_maxima is None else temporal_maxima.get(key, 0)
            if rule.maximum is not None and peak > rule.maximum:
                trace.problem(
                    "max_cardinality",
                    f"allows at most {rule.maximum} distinct reported values, found {peak}",
                    "review competing values and the explicit integrity constraints",
                    target="entity",
                    record_id=entity_id,
                    concept_id=rule.predicate_id,
                    evidence_ids=tuple(sorted(supporting.get(key, ()))),
                )
    if index.ontology.cardinalities:
        trace.step("constraints", "batch", None, start)
    else:
        trace.step(
            "constraints",
            "batch",
            None,
            start,
            omitted="selected ontology has no cardinality rules",
        )


class _ClaimOptions(TypedDict, total=False):
    quarantine: bool
    consider_extension: bool
    concept_id: str
    path: tuple[str | int, ...]


def _claim_problem(
    trace: Trace,
    claim: ClaimRecord,
    code: Code,
    message: str,
    handling: str,
    **kwargs: Unpack[_ClaimOptions],
) -> None:
    trace.problem(
        code,
        message,
        handling,
        target="claim",
        record_id=claim.claim_id,
        evidence_ids=claim.evidence_ids,
        **kwargs,
    )


def _error_message(error: BaseException) -> str:
    return str(error).splitlines()[0] or type(error).__name__
