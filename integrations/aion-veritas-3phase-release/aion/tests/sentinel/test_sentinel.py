"""Regression coverage for the candidate authority, temporal proof and read-only handoff."""

import json
from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.domains.nexus import fixture as nx
from aion.domains.nexus.demo import point, read_inputs
from aion.domains.nexus.engine import NexusSession, combined
from aion.domains.nexus.vocabulary import checked_index
from aion.domains.sentinel.admission import MAX_SOURCE_AGE, AdmissionService
from aion.domains.sentinel.command import ProofQuery, ReplayQuery, Request, Response, run_request
from aion.domains.sentinel.contracts import Candidate
from aion.domains.sentinel.demo import demonstrate
from aion.domains.sentinel.projection import Projection
from aion.domains.sentinel.workflow import (
    CONFIRMED,
    Runtime,
    curated_review,
    document,
    make_candidate,
    run,
)
from aion.mnemosyne.contracts import EventLog
from aion.mnemosyne.projection import TemporalError

ROOT = Path("domains/cybersecurity")
NEXUS = ROOT / "nexus"


@pytest.fixture(scope="module")
def runtime() -> Runtime:
    return run(NEXUS, checked_index(NEXUS))


@pytest.fixture(scope="module")
def artifacts(runtime: Runtime, tmp_path_factory: pytest.TempPathFactory) -> Path:
    output = tmp_path_factory.mktemp("sentinel-data")
    demonstrate(runtime, ROOT / "sentinel", output)
    return output


def test_full_demo_matches_public_expectations(artifacts: Path) -> None:
    result = json.loads((artifacts / "results.json").read_text())
    assert result["passed"] == result["total"] == 12
    assert all(result["development_criteria"].values())
    assert all(
        row["gate_correct"] == row["combined_correct"] == row["retirement_correct"] == row["total"]
        for row in result["preventive_comparison"].values()
    )
    assert result["withdrawal_invalidated_combined_derivations"] >= 1
    commands = artifacts / "command-center"
    requests = sorted(commands.glob("*.request.json"))
    assert len(requests) == 12
    for request in requests:
        Request.from_json(request.read_bytes())
        Response.from_json(
            request.with_name(request.name.replace(".request.", ".response.")).read_bytes()
        )
    for label, expected in (
        ("block", "BLOCK_UNDER_MODELED_POLICY"),
        ("pass", "PASS_UNDER_MODELED_POLICY"),
        ("insufficient", "INSUFFICIENT_EVIDENCE"),
        ("review", "REVIEW_REQUIRED"),
    ):
        response = Response.from_json((commands / f"{label}.response.json").read_bytes())
        assert response.gate is not None and response.gate.status == expected


def test_unicode_span_and_model_cannot_mark_itself_verified(runtime: Runtime) -> None:
    wire = runtime.proposal_wires["S006"]
    candidate = Candidate.parse(wire)
    doc = document("current", CONFIRMED)
    source = doc.observation.source.content
    assert source is not None
    passage = candidate.proposal.passage
    assert source.encode()[passage.start_byte : passage.end_byte].decode() == CONFIRMED
    assert source.index(CONFIRMED) < passage.start_byte
    bad_state = wire.replace(b'"UNTRUSTED"', b'"ADMITTED_UNDER_POLICY"')
    with pytest.raises(ValueError):
        Candidate.parse(bad_state)
    duplicate = wire.replace(
        b'{"admission_state":', b'{"admission_state":"UNTRUSTED","admission_state":', 1
    )
    with pytest.raises(ValueError):
        Candidate.parse(duplicate)
    with pytest.raises(ValueError):
        Candidate.parse(wire.replace(b'"start_byte":98', b'"start_byte":97'))
    assert runtime.controls["S003"].receipt is None
    assert runtime.controls["S006-authorization"].receipt is None


def test_eligible_proof_expires_without_changing_prior_snapshot(runtime: Runtime) -> None:
    recorded = point(runtime.cutoffs["admitted"])
    source = document("current", CONFIRMED)
    expiry_scope = recorded.model_copy(
        update={"valid_at": source.observation.when + MAX_SOURCE_AGE}
    )
    assert not combined(runtime.session, runtime.session.frame(expiry_scope), nx.NEW).proof_ids
    assert combined(runtime.session, runtime.session.frame(recorded), nx.NEW).proof_ids


def test_withdrawal_uses_trusted_receipt_after_restart(runtime: Runtime) -> None:
    cutoff = runtime.cutoffs["admitted"]
    exported = EventLog.from_json(runtime.session.store.export_log())
    from aion.mnemosyne.store import log_checksum

    prefix = exported.model_copy(update={"commits": exported.commits[:cutoff]})
    prefix = prefix.model_copy(update={"content_sha256": log_checksum(prefix)})
    doc = document("current", CONFIRMED)
    index = runtime.session.index
    ledger, ledger_authority = nx.fresh(index, commits=cutoff)
    ledger.replay(canonical_json(prefix), write_token=ledger_authority)
    session = NexusSession(ledger, index)
    review_authority = object()
    service = AdmissionService(
        session,
        ledger_authority=ledger_authority,
        reviewer_authority=review_authority,
        sources=(doc.binding,),
        mappings=(curated_review(),),
    )
    before = ledger.export_log()
    with pytest.raises(TemporalError, match="unauthorized"):
        service.withdraw_source(doc.passage.evidence_id, authority=ledger_authority)
    assert ledger.export_log() == before
    admitted = service.submit(
        canonical_json(make_candidate(doc.passage)), point(cutoff), authority=review_authority
    )
    assert admitted.receipt is not None
    assert admitted.receipt.commit_sequence == cutoff
    assert ledger.export_log() == before

    # Rebuild a second empty service queue. Withdrawal must still include the dependent claim.
    restarted = AdmissionService(
        session,
        ledger_authority=ledger_authority,
        reviewer_authority=review_authority,
        sources=(doc.binding,),
        mappings=(curated_review(),),
    )
    assert restarted.entries == ()
    withdrawal = restarted.withdraw_source(doc.passage.evidence_id, authority=review_authority)
    assert len(withdrawal.events) == 2
    assert withdrawal == restarted.withdraw_source(
        doc.passage.evidence_id, authority=review_authority
    )
    after = point(withdrawal.sequence)
    assert not combined(session, session.frame(after), nx.NEW).proof_ids


def test_read_only_replay_rejects_unknown_commit_and_cutoff(runtime: Runtime) -> None:
    # The baseline release inputs remain exact across the extension.
    assert read_inputs(NEXUS, runtime.session.index) == runtime.fixture
    start = point(runtime.cutoffs["source-recorded"])
    original = runtime.session.store.export_log()
    bad = Request(
        schema_version="sentinel.1",
        query=ReplayQuery(op="replay_evidence_event", scope=start, commit_id="sentinel:untrusted"),
    )
    unavailable = bad.query.model_copy(update={"scope": point(999)})
    assert run_request(runtime, canonical_json(bad)).error == "UNKNOWN_ID"
    assert (
        run_request(runtime, canonical_json(bad.model_copy(update={"query": unavailable}))).error
        == "UNAVAILABLE_SCOPE"
    )
    assert runtime.session.store.export_log() == original


def test_proof_and_projection_resolve_only_authoritative_rows(
    runtime: Runtime, artifacts: Path
) -> None:
    scope = point(runtime.cutoffs["admitted"])
    request = Request(
        schema_version="sentinel.1",
        query=ProofQuery(op="inspect_supporting_proofs", scope=scope, combined_id=nx.NEW),
    )
    response = run_request(runtime, canonical_json(request))
    assert response.proofs and any(
        row.rule_id == "NX04-support" for row in response.proofs[0].derivations
    )
    trusted = Projection.from_json((artifacts / "neo4j" / "admitted.json").read_bytes())
    withdrawn = Projection.from_json((artifacts / "neo4j" / "source-withdrawn.json").read_bytes())
    assert any(edge.relation == "admittedWitness" for edge in trusted.edges)
    assert not any(edge.relation == "admittedWitness" for edge in withdrawn.edges)
    assert any(
        node.kind == "ReviewedAdmission" and node.state == "INELIGIBLE" for node in withdrawn.nodes
    )
    assert not any(node.record_id.startswith("sentinel:candidate:") for node in trusted.nodes)
    assert trusted.scope_key != withdrawn.scope_key
