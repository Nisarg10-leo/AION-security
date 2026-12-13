"""Append-only commit authority, cutoff reconstruction and event-backed differences."""

import json
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from threading import Lock

from pydantic import TypeAdapter

from aion.contracts import canonical_json
from aion.contracts.base import RecordId, Timestamp
from aion.cortex.contracts import CortexOntology
from aion.cortex.limits import check_size

from .contracts import (
    ChangeStatus,
    ClaimKey,
    ClaimState,
    Commit,
    CorrectClaim,
    EventLog,
    EvidenceChange,
    HistoryEntry,
    KnowledgeDiff,
    KnowledgeSnapshot,
    OntologyState,
    RecordClaim,
    RecordDisagreement,
    RecordEvidence,
    RetractClaim,
    SupersedeClaim,
    TemporalQuery,
    TemporalTransaction,
)
from .limits import MAX_COMMITS, MAX_EVENTS, MAX_LOG_BYTES
from .projection import Projection, TemporalError, apply_operations, validate_admissions
from .time import membership

_ID = TypeAdapter(RecordId)
_INSTANT = TypeAdapter(Timestamp)


@dataclass(frozen=True, slots=True)
class ReasoningSnapshot:
    knowledge: KnowledgeSnapshot
    ontology: CortexOntology
    claim_events: tuple[tuple[str, str], ...]
    all_claims: tuple[ClaimState, ...] = ()


class TemporalStore:
    """One process-local history. Canonical commit bytes are the sole authority."""

    def __init__(
        self,
        domain_id: str,
        *,
        write_token: object,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._domain_id = _ID.validate_python(domain_id, strict=True)
        if write_token is None:
            raise ValueError("an opaque write capability is required")
        self._write_token = write_token
        self._clock = clock if clock is not None else lambda: datetime.now(UTC)
        self._commits: tuple[bytes, ...] = ()
        self._lock = Lock()

    def _authorize(self, write_token: object) -> None:
        if write_token is not self._write_token:
            raise TemporalError("unauthorized temporal write")

    def _read(self) -> tuple[Commit, ...]:
        with self._lock:
            encoded = self._commits
        return tuple(Commit.model_validate_json(item) for item in encoded)

    def commit(self, data: str | bytes, *, actor_id: str, write_token: object) -> Commit:
        self._authorize(write_token)
        request = TemporalTransaction.from_json(data)
        canonical = canonical_json(request)
        check_size(canonical, TemporalTransaction.max_wire_bytes)
        actor = _ID.validate_python(actor_id, strict=True)
        with self._lock:
            commits = tuple(Commit.model_validate_json(item) for item in self._commits)
            for existing in commits:
                if request.request_id == existing.request_id:
                    if existing.actor_id != actor or canonical != canonical_json(
                        _request(existing)
                    ):
                        raise TemporalError(
                            "request ID already recorded with different actor or operations"
                        )
                    return existing
            attempted_at = _INSTANT.validate_python(self._clock())
            state = _project(self._domain_id, commits)
            events = apply_operations(state, request.request_id, request.operations)
            validate_admissions(state, request.operations)
            committed_at = _INSTANT.validate_python(self._clock())
            prior = commits[-1].committed_at if commits else None
            _check_time(attempted_at, committed_at, prior)
            commit = Commit(
                request_id=request.request_id,
                actor_id=actor,
                sequence=len(commits) + 1,
                attempted_at=attempted_at,
                committed_at=committed_at,
                events=events,
            )
            encoded = (*self._commits, canonical_json(commit))
            _check_budget(encoded, sum(len(item.events) for item in commits) + len(events))
            self._commits = encoded
            return commit

    def export_log(self) -> bytes:
        skeleton = EventLog(
            schema_version="3.0",
            domain_id=self._domain_id,
            commits=self._read(),
            content_sha256="0" * 64,
        )
        raw = canonical_json(skeleton.model_copy(update={"content_sha256": log_checksum(skeleton)}))
        check_size(raw, MAX_LOG_BYTES)
        return raw

    def replay(self, data: str | bytes, *, write_token: object) -> None:
        """Validate an export into an empty history. Import becomes visible atomically."""
        self._authorize(write_token)
        log = EventLog.from_json(data)
        if log.domain_id != self._domain_id or log.content_sha256 != log_checksum(log):
            raise TemporalError("event log domain or content checksum mismatch")
        _check_budget(
            tuple(canonical_json(item) for item in log.commits),
            sum(len(item.events) for item in log.commits),
        )
        with self._lock:
            if self._commits:
                raise TemporalError("event import requires an empty temporal store")
            state = Projection(self._domain_id)
            seen: set[str] = set()
            encoded = []
            prior = None
            for sequence, commit in enumerate(log.commits, start=1):
                if commit.sequence != sequence or commit.request_id in seen:
                    raise TemporalError("event log has a missing sequence or repeated request ID")
                _check_time(commit.attempted_at, commit.committed_at, prior)
                request = _request(commit)
                check_size(canonical_json(request), TemporalTransaction.max_wire_bytes)
                generated = apply_operations(state, request.request_id, request.operations)
                if commit.events != generated:
                    raise TemporalError(
                        "event log has invalid event identity, order or dependency metadata"
                    )
                validate_admissions(state, request.operations)
                seen.add(commit.request_id)
                prior = commit.committed_at
                encoded.append(canonical_json(commit))
            self._commits = tuple(encoded)

    def query(self, spec: TemporalQuery | None = None) -> KnowledgeSnapshot:
        query = _query(spec)
        commits = _selected(self._read(), query)
        return _snapshot(self._domain_id, query, commits, _project(self._domain_id, commits))

    def reasoning_snapshot(self, spec: TemporalQuery) -> ReasoningSnapshot:
        query = _query(spec)
        version = query.ontology_version
        if version is None:
            raise TemporalError("reasoning requires an explicit ontology version")
        commits = _selected(self._read(), query)
        state = _project(self._domain_id, commits)
        if version not in state.fingerprints:
            raise TemporalError("ontology version was unavailable at the selected cutoff")
        knowledge = _snapshot(self._domain_id, query, commits, state)
        claim_events = tuple(
            sorted(
                (entry.event.operation.claim.observation.record.claim_id, entry.event.event_id)
                for entry in _history_entries(commits, version)
                if isinstance(entry.event.operation, RecordClaim)
            )
        )
        all_claims = tuple(item for key, item in sorted(state.claims.items()) if key[0] == version)
        return ReasoningSnapshot(
            knowledge,
            state.registry.resolve(self._domain_id, version).ontology,
            claim_events,
            all_claims,
        )

    def claim_history(
        self,
        ontology_version: str,
        claim_id: str,
        *,
        cutoff: TemporalQuery | None = None,
    ) -> tuple[HistoryEntry, ...]:
        entries = _history(self._read(), ontology_version, cutoff)
        related = _connected(entries, {claim_id}, evidence=False)
        return tuple(
            entry
            for entry in entries
            if isinstance(
                entry.event.operation,
                (
                    RecordClaim,
                    CorrectClaim,
                    SupersedeClaim,
                    RetractClaim,
                    ChangeStatus,
                    RecordDisagreement,
                ),
            )
            and related.intersection(entry.event.affected_ids)
        )

    def evidence_history(
        self,
        ontology_version: str,
        evidence_id: str,
        *,
        cutoff: TemporalQuery | None = None,
    ) -> tuple[HistoryEntry, ...]:
        return _evidence_entries(_history(self._read(), ontology_version, cutoff), {evidence_id})

    def claim_evidence_history(
        self,
        ontology_version: str,
        claim_id: str,
        *,
        cutoff: TemporalQuery | None = None,
    ) -> tuple[HistoryEntry, ...]:
        # Resolve both histories from one captured sequence to avoid mixed concurrent cutoffs.
        entries = _history(self._read(), ontology_version, cutoff)
        related = _connected(entries, {claim_id}, evidence=False)
        cites = {
            evidence_id
            for entry in entries
            if isinstance(
                entry.event.operation,
                (RecordClaim, CorrectClaim, SupersedeClaim, RetractClaim, ChangeStatus),
            )
            and related.intersection(entry.event.affected_ids)
            for evidence_id in entry.event.evidence_ids
        }
        return _evidence_entries(entries, cites)

    def diff(self, before: TemporalQuery, after: TemporalQuery) -> KnowledgeDiff:
        low, high = _query(before), _query(after)
        if (low.valid_at, low.unknown_mode, low.ontology_version) != (
            high.valid_at,
            high.unknown_mode,
            high.ontology_version,
        ):
            raise TemporalError(
                "compare states with equal valid-time, unknown and ontology filters"
            )
        commits = self._read()
        start, stop = _selected(commits, low), _selected(commits, high)
        if len(start) > len(stop):
            raise TemporalError("the before cutoff must precede the after cutoff")
        earlier = _snapshot(self._domain_id, low, start, _project(self._domain_id, start))
        state = _project(self._domain_id, stop)
        later = _snapshot(self._domain_id, high, stop, state)
        changes = _history_entries(stop[len(start) :], high.ontology_version)
        support = _changed_support(state, changes)
        added, removed = _visible_delta(earlier, later)
        return KnowledgeDiff(
            schema_version="3.0",
            domain_id=self._domain_id,
            before_sequence=earlier.through_sequence,
            after_sequence=later.through_sequence,
            before_fingerprint=earlier.fingerprint,
            after_fingerprint=later.fingerprint,
            added_visible=added,
            removed_visible=removed,
            changes=changes,
            supporting_evidence_changes=support,
        )


def _json(data: object) -> bytes:
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


def log_checksum(log: EventLog) -> str:
    return sha256(_json(log.model_dump(mode="json", exclude={"content_sha256"}))).hexdigest()


def _request(commit: Commit) -> TemporalTransaction:
    return TemporalTransaction(
        schema_version="3.0",
        request_id=commit.request_id,
        operations=tuple(event.operation for event in commit.events),
    )


def _check_budget(encoded: tuple[bytes, ...], events: int) -> None:
    if (
        len(encoded) > MAX_COMMITS
        or events > MAX_EVENTS
        or sum(map(len, encoded)) > MAX_LOG_BYTES - 2048
    ):
        raise TemporalError("temporal log exceeds its commit, event or byte budget")


def _check_time(attempt: datetime, commit: datetime, prior: datetime | None) -> None:
    if commit < attempt or (prior is not None and commit < prior):
        raise TemporalError("commit clock moved backwards or precedes the attempt")


def _query(spec: TemporalQuery | None) -> TemporalQuery:
    return (
        TemporalQuery(schema_version="3.0") if spec is None else TemporalQuery.model_validate(spec)
    )


def _selected(commits: tuple[Commit, ...], query: TemporalQuery) -> tuple[Commit, ...]:
    return tuple(
        commit
        for commit in commits
        if (query.through_sequence is None or commit.sequence <= query.through_sequence)
        and (query.known_at is None or commit.committed_at <= query.known_at)
    )


def _project(domain: str, commits: tuple[Commit, ...]) -> Projection:
    state = Projection(domain)
    for commit in commits:
        operations = tuple(event.operation for event in commit.events)
        apply_operations(state, commit.request_id, operations)
    return state


def matches_query(claim: ClaimState, query: TemporalQuery) -> bool:
    if claim.remaining == ():
        return False
    if query.valid_at is None:
        return True
    at = query.valid_at
    if claim.remaining is not None:
        return query.unknown_mode != "only" and any(
            window.includes(at) for window in claim.remaining
        )
    result = membership(claim.claim.effective_validity(), at)
    return (result == "definite" and query.unknown_mode != "only") or (
        result == "possible" and query.unknown_mode in {"include", "only"}
    )


def _snapshot(
    domain: str,
    query: TemporalQuery,
    commits: tuple[Commit, ...],
    state: Projection,
) -> KnowledgeSnapshot:
    versions = {
        version
        for version in state.fingerprints
        if query.ontology_version is None or query.ontology_version == version
    }
    ontologies = tuple(
        OntologyState(ontology_version=v, fingerprint=state.fingerprints[v])
        for v in sorted(versions)
    )
    entities = tuple(item for key, item in sorted(state.entities.items()) if key[0] in versions)
    evidence = tuple(item for key, item in sorted(state.evidence.items()) if key[0] in versions)
    claims = {
        key: item
        for key, item in sorted(state.claims.items())
        if key[0] in versions and matches_query(item, query)
    }
    disagreements = tuple(
        item
        for (version, left, right, _), item in sorted(state.disagreements.items())
        if (version, left) in claims and (version, right) in claims
    )
    result = KnowledgeSnapshot(
        schema_version="3.0",
        domain_id=domain,
        through_sequence=commits[-1].sequence if commits else 0,
        query=query,
        fingerprint="0" * 64,
        ontologies=ontologies,
        entities=entities,
        evidence=evidence,
        claims=tuple(claims.values()),
        disagreements=disagreements,
    )
    return fingerprint_snapshot(result)


def fingerprint_snapshot(snapshot: KnowledgeSnapshot) -> KnowledgeSnapshot:
    semantic = snapshot.model_dump(
        mode="json", exclude={"query", "fingerprint", "through_sequence"}
    )
    return snapshot.model_copy(update={"fingerprint": sha256(_json(semantic)).hexdigest()})


def _history_entries(
    commits: tuple[Commit, ...], ontology_version: str | None
) -> tuple[HistoryEntry, ...]:
    return tuple(
        HistoryEntry(
            sequence=commit.sequence,
            committed_at=commit.committed_at,
            actor_id=commit.actor_id,
            event=event,
        )
        for commit in commits
        for event in commit.events
        if ontology_version is None or ontology_version == event.ontology_version
    )


def _history(
    commits: tuple[Commit, ...],
    ontology_version: str,
    cutoff: TemporalQuery | None,
) -> tuple[HistoryEntry, ...]:
    query = _query(cutoff)
    if query.valid_at is not None or query.ontology_version not in (None, ontology_version):
        raise TemporalError(
            "record history uses transaction cutoffs and the requested ontology version"
        )
    return _history_entries(_selected(commits, query), ontology_version)


def _connected(entries: tuple[HistoryEntry, ...], seeds: set[str], *, evidence: bool) -> set[str]:
    links: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        op = entry.event.operation
        pair = (
            (isinstance(op, RecordEvidence) and op.previous_id is not None)
            if evidence
            else isinstance(op, (CorrectClaim, SupersedeClaim))
        )
        if pair:
            a, b = entry.event.affected_ids
            links[a].add(b)
            links[b].add(a)
    visited = set(seeds)
    pending = list(seeds)
    while pending:
        neighbours = links[pending.pop()] - visited
        visited.update(neighbours)
        pending.extend(neighbours)
    return visited


def _evidence_entries(entries: tuple[HistoryEntry, ...], ids: set[str]) -> tuple[HistoryEntry, ...]:
    related = _connected(entries, ids, evidence=True)
    return tuple(
        entry
        for entry in entries
        if isinstance(entry.event.operation, RecordEvidence)
        and related.intersection(entry.event.affected_ids)
    )


def _changed_support(
    state: Projection, changes: tuple[HistoryEntry, ...]
) -> tuple[EvidenceChange, ...]:
    result = []
    for entry in changes:
        op = entry.event.operation
        if isinstance(op, (CorrectClaim, SupersedeClaim)):
            before = state.claims[
                (op.ontology_version, op.previous_id)
            ].claim.observation.record.evidence_ids
            after = state.claims[
                (op.ontology_version, op.replacement_id)
            ].claim.observation.record.evidence_ids
            if before != after:
                result.append(
                    EvidenceChange(
                        event_id=entry.event.event_id,
                        ontology_version=op.ontology_version,
                        previous_claim_id=op.previous_id,
                        replacement_claim_id=op.replacement_id,
                        before=before,
                        after=after,
                    )
                )
    return tuple(result)


def _visible_delta(
    before: KnowledgeSnapshot,
    after: KnowledgeSnapshot,
) -> tuple[tuple[ClaimKey, ...], tuple[ClaimKey, ...]]:
    old = {
        (claim.ontology_version, claim.claim.observation.record.claim_id) for claim in before.claims
    }
    new = {
        (claim.ontology_version, claim.claim.observation.record.claim_id) for claim in after.claims
    }
    return (
        tuple(ClaimKey(ontology_version=v, claim_id=i) for v, i in sorted(new - old)),
        tuple(ClaimKey(ontology_version=v, claim_id=i) for v, i in sorted(old - new)),
    )
