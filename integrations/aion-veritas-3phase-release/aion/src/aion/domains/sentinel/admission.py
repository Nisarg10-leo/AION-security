"""Operator-authorized interpretation of an independently recorded source revision."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from threading import Lock
from typing import Protocol

from aion.contracts import canonical_json
from aion.contracts.knowledge import KnownValidity
from aion.cortex.provenance import source_key, verify
from aion.domains.cybersecurity import sample as d
from aion.domains.cybersecurity.domain import term
from aion.domains.nexus import fixture as nx
from aion.domains.nexus.engine import NexusSession, ValidatedPoint
from aion.domains.veritas import fixture as v
from aion.domains.veritas.contracts import Scope
from aion.mnemosyne.contracts import Commit, EventLog, EvidenceState, RecordClaim, RecordEvidence
from aion.mnemosyne.projection import TemporalError

from .contracts import Admission, Candidate, Receipt, Status

POLICY = "sentinel:review-policy:1"
MAX_SOURCE_AGE = timedelta(days=10)


class ProviderUnavailable(RuntimeError):
    """An optional provider cannot produce a proposal."""


class ProposalProvider(Protocol):
    def propose(self, source: str) -> bytes: ...


def propose(provider: ProposalProvider, source: str) -> bytes | None:
    try:
        return provider.propose(source)
    except ProviderUnavailable:
        return None


@dataclass(frozen=True, slots=True)
class SourceBinding:
    evidence_id: str
    marker_claim_id: str


@dataclass(frozen=True, slots=True)
class ReviewedMapping:
    review_id: str
    reviewer_id: str
    interpretation_sha256: str
    ontology_fingerprint: str
    rule_fingerprint: str
    family: str


class AdmissionService:
    """One curated writer for its source bindings. Provider output is always untrusted."""

    def __init__(
        self,
        session: NexusSession,
        *,
        ledger_authority: object,
        reviewer_authority: object,
        sources: tuple[SourceBinding, ...],
        mappings: tuple[ReviewedMapping, ...],
    ) -> None:
        if reviewer_authority is None or reviewer_authority is ledger_authority:
            raise ValueError("a separate review capability is required")
        self.session = session
        self._ledger_authority = ledger_authority
        self._reviewer_authority = reviewer_authority
        self._sources = {row.evidence_id: row for row in sources}
        self._mappings = {row.interpretation_sha256: row for row in mappings}
        self._lock = Lock()
        self._entries: list[Admission] = []

    @property
    def entries(self) -> tuple[Admission, ...]:
        with self._lock:
            return tuple(self._entries)

    def submit(self, wire: bytes, scope: Scope, *, authority: object | None = None) -> Admission:
        with self._lock:
            result = self._inspect(wire, scope, authority)
            if result not in self._entries:
                self._entries.append(result)
            return result

    def _inspect(self, wire: bytes, scope: Scope, authority: object | None) -> Admission:
        result = Admission(
            wire_sha256=sha256(wire).hexdigest(),
            status="STRUCTURALLY_INVALID",
            reason="Candidate envelope, type, identity or byte range is invalid.",
            input_sequence=scope.through_sequence,
            input_valid_at=scope.valid_at,
        )
        try:
            candidate = Candidate.parse(wire)
        except (ValueError, RecursionError):
            return result

        query = self.session.temporal_query(scope.valid_at, scope.through_sequence)
        # The same raw snapshot supplies both evidence and the exact scope check.
        snapshot = self.session.store.query(query)
        if snapshot.through_sequence != scope.through_sequence:
            raise ValueError("exact knowledge cutoff is unavailable")
        result = result.model_copy(
            update={"candidate": candidate, "ledger_snapshot_fingerprint": snapshot.fingerprint}
        )

        def outcome(status: Status, reason: str, receipt: Receipt | None = None) -> Admission:
            return result.model_copy(
                update={"status": status, "reason": reason, "receipt": receipt}
            )

        point = ValidatedPoint(snapshot, self.session.index)
        claim = candidate.proposal.assertion
        if any(
            node not in point.visible(kind)
            for node, kind in (
                (claim.condition_id, "ExposureCondition"),
                (claim.deployment_id, "Deployment"),
                (claim.asset_id, "BusinessAsset"),
            )
        ):
            return outcome(
                "UNKNOWN_ENTITY", "A referenced identifier is absent in its required type."
            )
        facts = point.facts
        if (
            claim.deployment_id,
            claim.asset_id,
            claim.configuration,
            "shared-assurance-review",
        ) != (
            facts.target(claim.condition_id, "conditionDeployment"),
            facts.target(claim.condition_id, "conditionAsset"),
            facts.text(claim.condition_id, "conditionConfiguration"),
            facts.text(claim.condition_id, "conditionKind"),
        ):
            return outcome(
                "INCOMPATIBLE_SCOPE", "The declared scope differs from the typed condition."
            )

        passage = candidate.proposal.passage
        binding = self._sources.get(passage.evidence_id)
        stored = point.evidence.get(passage.evidence_id)
        if binding is None or stored is None:
            return outcome(
                "INSUFFICIENT_EVIDENCE", "No independently bound source revision was found."
            )
        source = stored.evidence
        origin = source.record
        raw = (source.content or "").encode("utf-8")
        if (
            origin.source_id != passage.source_id
            or origin.source_record_id != passage.source_record_id
            or origin.source_fingerprint != passage.source_fingerprint
            or source.kind != "observed"
            or verify(source).integrity != "verified"
            or raw[passage.start_byte : passage.end_byte] != passage.excerpt.encode("utf-8")
        ):
            return outcome(
                "INSUFFICIENT_EVIDENCE", "The attributed source bytes do not support this citation."
            )

        stamp = stored.source_times.modified_at or stored.source_times.published_at
        marker = next(
            (
                row.claim.observation.record
                for row in snapshot.claims
                if row.claim.observation.record.claim_id == binding.marker_claim_id
                and row.epistemic_status in {"accepted", "reported"}
            ),
            None,
        )
        if (
            stamp is None
            or not stamp <= scope.valid_at < stamp + MAX_SOURCE_AGE
            or marker is None
            or source_key(marker) != source_key(origin)
            or passage.evidence_id not in marker.evidence_ids
            or any(row.previous_id == passage.evidence_id for row in snapshot.evidence)
        ):
            return outcome(
                "STALE_EVIDENCE", "Source is outside its eligibility window, revised or withdrawn."
            )

        mapping = self._mappings.get(candidate.proposal.interpretation_sha256)
        if (
            mapping is None
            or authority is not self._reviewer_authority
            or mapping.ontology_fingerprint != self.session.index.fingerprint
            or mapping.rule_fingerprint != self.session.pin.fingerprint
        ):
            return outcome(
                "SEMANTIC_REVIEW_REQUIRED",
                "An exact citation requires an independently approved interpretation and reviewer authorization.",
            )

        log = EventLog.from_json(self.session.store.export_log())
        approved_id = v.key("sentinel-admit-" + mapping.interpretation_sha256)
        previous = next((item for item in log.commits if item.request_id == approved_id), None)
        if previous is not None:
            if scope.through_sequence < previous.sequence:
                return outcome("STALE_EVIDENCE", "Select current knowledge for a reviewed write.")
            return outcome(
                "ADMITTED_UNDER_POLICY",
                "This reviewed interpretation already has a receipt.",
                self._receipt(previous, mapping, stamp + MAX_SOURCE_AGE),
            )
        if len(log.commits) != scope.through_sequence:
            return outcome("STALE_EVIDENCE", "Select current knowledge for a reviewed write.")
        receipt = self._commit(candidate, mapping, stored, stamp)
        return outcome(
            "ADMITTED_UNDER_POLICY",
            "Reviewed interpretation committed through Core admission.",
            receipt,
        )

    def _commit(
        self, candidate: Candidate, mapping: ReviewedMapping, source: EvidenceState, stamp: datetime
    ) -> Receipt:
        witness = "sentinel:witness:" + mapping.interpretation_sha256
        records = v.Records(source.evidence, stamp, d.Seed())
        records.add(
            "CombinedExposureEvidence",
            witness,
            witnessForCondition=d.ref(candidate.proposal.assertion.condition_id),
            witnessFamily=d.lit(mapping.family),
        )
        records.claim(witness, "witnessDisposition", d.lit("confirmed"))
        expiry = stamp + MAX_SOURCE_AGE
        operations = []
        for item in records.operations():
            if isinstance(item, RecordEvidence):
                continue
            if isinstance(item, RecordClaim):
                observation = item.claim.observation
                record = observation.record.model_copy(
                    update={"valid_time": KnownValidity(kind="known", start=stamp, end=expiry)}
                )
                reviewed = observation.model_copy(
                    update={
                        "record": record,
                        "metadata": {
                            "admission_policy": POLICY,
                            "review_id": mapping.review_id,
                            "reviewer_id": mapping.reviewer_id,
                            "candidate_id": candidate.candidate_id,
                            "passage_start_byte": candidate.proposal.passage.start_byte,
                            "passage_end_byte": candidate.proposal.passage.end_byte,
                            "interpretation_sha256": mapping.interpretation_sha256,
                        },
                    }
                )
                item = item.model_copy(
                    update={"claim": item.claim.model_copy(update={"observation": reviewed})}
                )
            operations.append(nx.rewrite(item, self.session.index, self.session.pin.fingerprint))
        tx = v.tx("sentinel-admit-" + mapping.interpretation_sha256, *operations)
        commit = self.session.store.commit(
            canonical_json(tx), actor_id=mapping.reviewer_id, write_token=self._ledger_authority
        )
        return self._receipt(commit, mapping, expiry)

    @staticmethod
    def _receipt(commit: Commit, mapping: ReviewedMapping, expiry: datetime) -> Receipt:
        observation = next(
            event.operation.claim.observation.record
            for event in commit.events
            if isinstance(event.operation, RecordClaim)
            and event.operation.claim.observation.record.predicate_id == term("witnessDisposition")
        )
        return Receipt(
            review_id=mapping.review_id,
            reviewer_id=mapping.reviewer_id,
            interpretation_sha256=mapping.interpretation_sha256,
            witness_id=observation.subject_id,
            disposition_claim_id=observation.claim_id,
            commit_sequence=commit.sequence,
            evidence_expires_at=expiry,
        )

    def withdraw_source(self, evidence_id: str, *, authority: object) -> Commit:
        """Withdraw the source marker and all dependent dispositions in one authorized event."""
        if authority is not self._reviewer_authority:
            raise TemporalError("unauthorized SENTINEL source withdrawal")
        with self._lock:
            binding = self._sources[evidence_id]
            log = EventLog.from_json(self.session.store.export_log())
            dependent = set()
            for commit in log.commits:
                if not commit.request_id.startswith(v.key("sentinel-admit-")):
                    continue
                for event in commit.events:
                    operation = event.operation
                    if not isinstance(operation, RecordClaim):
                        continue
                    observation = operation.claim.observation
                    row = observation.record
                    if (
                        observation.metadata.get("admission_policy") == POLICY
                        and row.predicate_id == term("witnessDisposition")
                        and evidence_id in row.evidence_ids
                    ):
                        dependent.add(row.claim_id)
            ident = sha256(evidence_id.encode("utf-8")).hexdigest()
            tx = v.tx(
                "sentinel-withdraw-" + ident,
                nx.withdraw(binding.marker_claim_id),
                *(nx.withdraw(item) for item in sorted(dependent)),
            )
            return self.session.store.commit(
                canonical_json(tx),
                actor_id="sentinel:source-review-authority",
                write_token=self._ledger_authority,
            )
