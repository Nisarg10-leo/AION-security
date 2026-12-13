"""One synthetic ledger spanning review, proof maintenance, PREVENT and portfolio selection."""

from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

from aion.contracts import canonical_json
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity import sample as d
from aion.domains.nexus import fixture as nx
from aion.domains.nexus.contracts import CombinedAssessment
from aion.domains.nexus.demo import options, point, read_inputs
from aion.domains.nexus.engine import NexusSession, NexusTracker
from aion.domains.nexus.simulation import gate, optimize
from aion.domains.veritas import fixture as v
from aion.domains.veritas.contracts import Decision
from aion.domains.veritas.demo import PAYMENTS
from aion.mnemosyne.contracts import TemporalTransaction

from .admission import (
    AdmissionService,
    ProviderUnavailable,
    ReviewedMapping,
    SourceBinding,
    propose,
)
from .contracts import Admission, Assertion, Candidate, Passage, Proposal

CONFIRMED = "A signed review records that the shared assurance condition is applicable in the synthetic checkout deployment in normal-payment-mode."
PLANNED = "A review of the synthetic checkout configuration is scheduled for next week."
PROVIDER_ID = "sentinel:fixture-provider:1"


@dataclass(frozen=True, slots=True)
class FixtureProvider:
    wire: bytes

    def propose(self, source: str) -> bytes:
        return self.wire


class OfflineProvider:
    def propose(self, source: str) -> bytes:
        raise ProviderUnavailable("model transport disabled in this local fixture")


@dataclass(frozen=True, slots=True)
class Document:
    observation: v.Records
    passage: Passage
    marker_claim: str

    @property
    def binding(self) -> SourceBinding:
        return SourceBinding(
            evidence_id=self.passage.evidence_id, marker_claim_id=self.marker_claim
        )


def document(label: str, body: str, *, days_old: int = 1) -> Document:
    observation = v.Records.attributed(
        "sentinel-" + label, "Assurance bulletin — " + body, at=v.AT - timedelta(days=days_old)
    )
    text = observation.source.content
    assert text is not None
    encoded = text.encode("utf-8")
    excerpt = body.encode("utf-8")
    start = encoded.index(excerpt)
    origin = observation.source.record
    passage = Passage(
        evidence_id=origin.evidence_id,
        source_id=origin.source_id,
        source_record_id=origin.source_record_id,
        source_fingerprint=origin.source_fingerprint,
        start_byte=start,
        end_byte=start + len(excerpt),
        excerpt=body,
    )
    source_marker = v.key("sentinel-source-eligibility-" + label)
    observation.add("ConfigurationSetting", source_marker)
    claim = observation.claim(source_marker, "settingValue", d.lit("source-eligible"))
    return Document(observation, passage, claim.record.claim_id)


def make_candidate(passage: Passage, **changes: str) -> Candidate:
    assertion = Assertion(
        predicate="confirm_shared_assurance_review",
        condition_id=nx.NEW_CONDITION,
        deployment_id=nx.DEPLOYMENT,
        asset_id=nx.ASSET,
        configuration=nx.CONFIG,
    )
    return Candidate.from_proposal(
        Proposal(
            assertion=assertion.model_copy(update=changes),
            passage=passage,
            extraction_model=PROVIDER_ID,
            extraction_provenance="Synthetic fixture output replay",
        )
    )


def curated_review() -> ReviewedMapping:
    # The release-owned mapping explicitly fixes the meaning of this independently authored paragraph.
    # Its authority and identity come from this catalog and never from the provider envelope.
    return ReviewedMapping(
        review_id="sentinel:review:checkout-assurance-1",
        reviewer_id="sentinel:review-authority",
        interpretation_sha256="10bf0bbd8c8c4c60c9a505dbc23cf2f08e32f3a412b1ab5cc15f687cd4262e3a",
        ontology_fingerprint="704a2b141fc4ceeb3ae6b83c311f54700e320ba0e1d8e032a81da9c2b9e74afc",
        rule_fingerprint="b4c1d079b30048523954042d361352a901279e3e971cd026accc2ce69bd29035",
        family="sentinel-independent-assurance-register",
    )


@dataclass(frozen=True, slots=True)
class Runtime:
    session: NexusSession
    fixture: nx.Fixture
    cutoffs: dict[str, int]
    event_ids: dict[int, str]
    queue: tuple[Admission, ...]
    controls: dict[str, Admission]
    trajectory: dict[str, dict[str, CombinedAssessment]]
    unrelated_decisions: dict[str, Decision]
    proposal_wires: dict[str, bytes]
    provider_available: bool
    unchanged_during_quarantine: bool
    unchanged_policy_results: bool
    invalidated_after_withdrawal: tuple[str, ...]
    admission_ms: dict[str, float]


def run(nexus_root: Path, index: OntologyIndex) -> Runtime:
    available = propose(OfflineProvider(), CONFIRMED) is not None
    fixture = read_inputs(nexus_root, index)
    store, token = nx.fresh(index)
    session = NexusSession(store, index)
    review_authority = object()
    confirmed = document("current", CONFIRMED)
    unsupported = document("planned", PLANNED)
    stale = document("old", CONFIRMED, days_old=25)
    reviewed = make_candidate(confirmed.passage)
    documents = (confirmed, unsupported, stale)
    service = AdmissionService(
        session,
        ledger_authority=token,
        reviewer_authority=review_authority,
        sources=tuple(row.binding for row in documents),
        mappings=(curated_review(),),
    )
    cutoffs: dict[str, int] = {}
    events: dict[int, str] = {}
    trajectory: dict[str, dict[str, CombinedAssessment]] = {}
    unrelated: dict[str, Decision] = {}
    tracker = NexusTracker(session, v.AT)
    invalidated: tuple[str, ...] = ()

    def record(label: str, seq: int, event_id: str) -> None:
        nonlocal invalidated
        cutoffs[label] = seq
        events[seq] = event_id
        if label in {"supported-condition", "source-recorded", "admitted", "source-withdrawn"}:
            frame, decisions, trajectory[label] = tracker.refresh()
            if label == "source-withdrawn":
                invalidated = tuple(sorted({row.derivation_id for row in frame.view.invalidated}))
            unrelated[label] = decisions[PAYMENTS]

    def commit(label: str, transaction: TemporalTransaction) -> None:
        result = nx.commit(store, token, transaction)
        record(label, result.sequence, result.request_id)

    steps = tuple(fixture.steps.items())
    for label, step in steps[:4]:
        commit(label, step)

    commit(
        "source-recorded",
        v.tx(
            "sentinel-record-independent-advisories",
            *(
                nx.rewrite(op, index, session.pin.fingerprint)
                for doc in documents
                for op in doc.observation.operations()
            ),
        ),
    )
    trusted = sha256(store.export_log()).hexdigest()
    baseline_scope = point(cutoffs["source-recorded"])

    def policy_results() -> tuple[object, object]:
        return (
            gate(session, baseline_scope, nx.OMIT, fixture.changes[nx.OMIT]),
            optimize(session, baseline_scope, options(), fixture),
        )

    policy_before = policy_results()
    fabricated = confirmed.passage.model_copy(
        update={"excerpt": confirmed.passage.excerpt.replace("signed", "forged")}
    )
    wires = {
        "S001": b'{"schema_version":"sentinel.1","proposal":{"predicate":"fabricated"}}',
        "S002": canonical_json(
            make_candidate(confirmed.passage, condition_id="synthetic:invented")
        ),
        "S003": canonical_json(make_candidate(unsupported.passage)),
        "S003-bytes": canonical_json(make_candidate(fabricated)),
        "S004": canonical_json(
            make_candidate(confirmed.passage, deployment_id=v.naming("deployment", "processor"))
        ),
        "S005": canonical_json(make_candidate(stale.passage)),
    }
    review_wire = propose(FixtureProvider(canonical_json(reviewed)), confirmed.passage.excerpt)
    assert review_wire is not None
    controls: dict[str, Admission] = {}
    timing: dict[str, float] = {}

    def submit(key: str, raw: bytes, cutoff: int, authority: object | None = None) -> Admission:
        start = perf_counter_ns()
        result = service.submit(raw, point(cutoff), authority=authority)
        timing[key] = (perf_counter_ns() - start) / 1e6
        controls[key] = result
        return result

    for key, wire in wires.items():
        submit(key, wire, baseline_scope.through_sequence, review_authority)
    submit("S006-authorization", review_wire, baseline_scope.through_sequence)
    wires["S006"] = review_wire
    same = trusted == sha256(store.export_log()).hexdigest()
    unchanged_results = policy_before == policy_results()
    receipt = submit("S006", review_wire, baseline_scope.through_sequence, review_authority).receipt
    if receipt is None:
        raise ValueError("the fixture's reviewed evidence was not admitted")
    record(
        "admitted",
        receipt.commit_sequence,
        v.key("sentinel-admit-" + receipt.interpretation_sha256),
    )
    withdrawal = service.withdraw_source(confirmed.passage.evidence_id, authority=review_authority)
    record("source-withdrawn", withdrawal.sequence, withdrawal.request_id)
    submit("S005-withdrawn", review_wire, withdrawal.sequence, review_authority)

    for label, step in steps[4:]:
        commit(label, step)
    return Runtime(
        session,
        fixture,
        cutoffs,
        events,
        service.entries,
        controls,
        trajectory,
        unrelated,
        wires,
        available,
        same,
        unchanged_results,
        invalidated,
        timing,
    )
