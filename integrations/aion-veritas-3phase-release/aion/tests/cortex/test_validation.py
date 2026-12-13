import json
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import pytest

from aion.contracts import canonical_json
from aion.cortex.limits import MAX_JSON_BYTES
from aion.cortex.pipeline import CortexPipeline, GapReview
from aion.store import MemoryKnowledgeStore


def codes(check):
    return {item.code for item in check.diagnostics}


def send(fixture, **changes):
    _, _, token, pipeline, _, body = fixture
    return pipeline.ingest(json.dumps(dict(body, **changes)), write_token=token)


def after_commit(fixture, **changes):
    _, _, token, pipeline, _, body = fixture
    update = dict(schema_version="2.0", ontology_version=body["ontology_version"], **changes)
    return pipeline.ingest(json.dumps(update), write_token=token)


def test_authorized_subclass_validation_replay_and_independent_claims(cortex):
    _, bundle, token, pipeline, _, body = cortex
    expected = pipeline.validate(bundle.records)
    assert expected.outcome == "VALIDATED" and not pipeline.snapshot().claims
    assert pipeline.ingest(bundle.records, write_token=token) == expected
    current = pipeline.snapshot()
    assert len(current.claims) == 3
    assert {item.record.epistemic_status for item in current.claims} == {"reported"}
    assert current.claims[0].record.source_id != current.claims[1].record.source_id
    assert current.claims[0].record.object != current.claims[1].record.object
    assert current.claims[1].record.contradiction_ids == (current.claims[0].record.claim_id,)
    assert (
        pipeline.ingest(json.dumps(body, indent=2, sort_keys=True), write_token=token) == expected
    )
    assert pipeline.snapshot() == current
    assert expected.ontology_fingerprint == pipeline.ontology_fingerprint
    assert {item.status for item in expected.rules} == {"passed"}
    for evidence in expected.evidence:
        assert evidence.integrity == evidence.reference == "verified"
        assert evidence.authenticity == evidence.semantic_support == "unverified"
    current.evidence[0].metadata["attribution"]["format"] = "tampered copy"
    assert pipeline.snapshot().evidence[0].metadata["attribution"]["format"] == "notebook"


def test_raw_v1_store_port_and_unauthorized_v2_ingestion(cortex):
    store = MemoryKnowledgeStore()
    for name in ("put_claim", "put_entity", "put_evidence"):
        assert not hasattr(store, name)
    _, bundle, _, pipeline, _, _ = cortex
    assert codes(pipeline.ingest(bundle.records, write_token=object())) == {"unauthorized"}
    assert not pipeline.snapshot().evidence


@pytest.mark.parametrize(
    ("change", "code", "outcome"),
    (
        ("object_type", "invalid_domain_range", "REJECTED"),
        ("datatype", "invalid_domain_range", "REJECTED"),
        ("class_as_predicate", "invalid_domain_range", "REJECTED"),
        ("unknown_predicate", "unknown_predicate", "QUARANTINED"),
        ("unknown_class", "unknown_entity_type", "QUARANTINED"),
        ("missing_entity", "unresolved_entity", "QUARANTINED"),
        ("missing_evidence", "unresolved_evidence", "QUARANTINED"),
        ("missing_claim", "unresolved_claim", "QUARANTINED"),
        ("closed_time", "closed_transaction_time", "REJECTED"),
        ("accepted_status", "disallowed_status", "REJECTED"),
        ("wrong_version", "ontology_version_mismatch", "REJECTED"),
        ("nested_contract", "invalid_contract", "REJECTED"),
        ("inference", "unsupported_evidence", "QUARANTINED"),
        ("cross_source", "unsupported_evidence", "QUARANTINED"),
    ),
)
def test_failed_batch_has_no_partial_writes(cortex, change, code, outcome):
    _, bundle, token, pipeline, index, body = cortex
    first = body["claims"][0]["record"]
    if change == "object_type":
        first["object"]["entity_id"] = first["subject_id"]
    elif change == "datatype":
        body["claims"][2]["record"]["object"].update(
            datatype="http://www.w3.org/2001/XMLSchema#string", value="bad"
        )
    elif change == "class_as_predicate":
        first["predicate_id"] = index.ontology.subclasses[0].parent
    elif change == "unknown_predicate":
        first["predicate_id"] = "urn:unknown:predicate"
    elif change == "unknown_class":
        body["entities"][0]["record"]["type_id"] = "urn:unknown:class"
    elif change == "missing_entity":
        first["subject_id"] = "missing:entity"
    elif change == "missing_evidence":
        first["evidence_ids"] = ["missing:evidence"]
    elif change == "missing_claim":
        first["contradiction_ids"] = ["missing:claim"]
    elif change == "closed_time":
        first["transaction_time"]["superseded_at"] = "2026-01-06T13:00:00Z"
    elif change == "accepted_status":
        first["epistemic_status"] = "accepted"
    elif change == "wrong_version":
        first["ontology_version"] = "urn:unknown:version"
    elif change == "nested_contract":
        first["schema_version"] = "2.0"
    elif change == "inference":
        body["evidence"][0]["kind"] = "inference"
    elif change == "cross_source":
        first["evidence_ids"] = [body["evidence"][1]["record"]["evidence_id"]]
    result = pipeline.ingest(json.dumps(body), write_token=token)
    assert result.outcome == outcome
    assert code in codes(result)
    assert not any(
        (pipeline.snapshot().entities, pipeline.snapshot().claims, pipeline.snapshot().evidence)
    )
    assert any(rule.status == "not_evaluated" and rule.reason for rule in result.rules)
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"


def test_disjoint_entity_membership_and_inherited_constraints(cortex):
    _, bundle, token, pipeline, index, body = cortex
    (pair,) = index.ontology.disjoint_classes
    parent = index.ontology.subclasses[0].parent
    opposite = pair.right if pair.left == parent else pair.left
    body["entities"][0]["additional_types"] = [opposite]
    assert "disjoint_classes" in codes(send(cortex))
    assert not pipeline.snapshot().entities
    body["entities"][0].pop("additional_types")
    body["claims"].pop()
    assert codes(send(cortex)) == {"missing_required_property"}
    assert not pipeline.snapshot().entities
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"
    subject = body["entities"][0]["record"]["entity_id"]
    third_site = dict(body["entities"][1]["record"], entity_id="synthetic:third-site")
    extra = dict(
        body["claims"][0]["record"],
        claim_id="synthetic:third-report",
        subject_id=subject,
        object={"kind": "entity", "entity_id": third_site["entity_id"]},
    )
    assert codes(
        after_commit(cortex, entities=[{"record": third_site}], claims=[{"record": extra}])
    ) == {"max_cardinality"}
    assert len(pipeline.snapshot().entities) == 3
    assert len(pipeline.snapshot().claims) == 3
    duplicate_term = dict(extra, object=body["claims"][0]["record"]["object"])
    assert after_commit(cortex, claims=[{"record": duplicate_term}]).outcome == "VALIDATED"
    hypothetical = dict(extra, epistemic_status="hypothetical", claim_id="synthetic:hypothetical")
    assert (
        after_commit(
            cortex, entities=[{"record": third_site}], claims=[{"record": hypothetical}]
        ).outcome
        == "VALIDATED"
    )


def test_content_integrity_and_source_revision_identity(cortex):
    _, bundle, token, pipeline, _, body = cortex
    source = body["evidence"][0]
    tampered = dict(source, content="changed")
    decision = send(cortex, evidence=[tampered, body["evidence"][1]])
    assert decision.outcome == "REJECTED"
    assert "digest_mismatch" in codes(decision)
    assert any(
        item.integrity == "failed" and item.authenticity == "unverified"
        for item in decision.evidence
    )
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"
    snapshot = pipeline.snapshot()
    original = source["record"]
    changed_hash = sha256(b"changed").hexdigest()
    fingerprint = dict(original["source_fingerprint"], content_sha256=changed_hash)
    revision = dict(original, evidence_id="synthetic:changed", source_fingerprint=fingerprint)
    assert codes(after_commit(cortex, evidence=[dict(tampered, record=revision)])) == {
        "source_fingerprint_conflict"
    }
    assert pipeline.snapshot() == snapshot
    fingerprint["snapshot_id"] = "revision:new"
    assert after_commit(cortex, evidence=[dict(tampered, record=revision)]).outcome == "VALIDATED"
    assert set(item.record.evidence_id for item in pipeline.snapshot().evidence) == {
        *[item.record.evidence_id for item in snapshot.evidence],
        "synthetic:changed",
    }


def test_gap_hypothesis_requires_review_verified_evidence_and_resolved_mapping(cortex):
    _, bundle, token, pipeline, index, body = cortex
    known = body["claims"][0]["record"]
    declared = index.predicates[known["predicate_id"]]
    unknown = index.ontology.namespace + "unknown"
    gap = dict(known, claim_id="synthetic:gap", predicate_id=unknown)
    body["claims"].append({"record": gap})
    assert codes(pipeline.validate(json.dumps(body))) == {"unknown_predicate"}
    opts = dict(
        write_token=token,
        gap_reviews=(
            GapReview(unknown, declared.domain, declared.range, known["evidence_ids"][0]),
        ),
    )
    reviewed = CortexPipeline(
        bundle.registry, bundle.manifest.domain_id, body["ontology_version"], **opts
    )
    suspect = reviewed.validate(json.dumps(body))
    assert suspect.outcome == "QUARANTINED"
    assert codes(suspect) == {"unknown_predicate", "suspected_representation_gap"}
    assert [d.code for d in suspect.diagnostics if d.consider_extension] == [
        "suspected_representation_gap"
    ]
    ambiguous = CortexPipeline(
        bundle.registry,
        bundle.manifest.domain_id,
        body["ontology_version"],
        **opts,
        mappings={
            unknown: (declared.predicate_id, index.ontology.namespace + "alternateLocation"),
        },
    )
    assert codes(ambiguous.validate(json.dumps(body))) == {"ambiguous_mapping"}
    body["evidence"][0].pop("content")
    assert codes(reviewed.validate(json.dumps(body))) == {"unknown_predicate"}
    gap["object"]["entity_id"] = "synthetic:unknown-target"
    assert codes(reviewed.validate(json.dumps(body))) == {"unresolved_entity", "unknown_predicate"}


def test_malformed_and_oversized_inputs_have_controlled_deterministic_results(cortex):
    _, _, token, pipeline, _, _ = cortex
    for payload in (b"{", b'{"schema_version":"1.0","schema_version":"2.0"}', b"\xff", "[" * 1500):
        result = pipeline.ingest(payload, write_token=token)
        assert result.outcome == "REJECTED" and codes(result) == {"invalid_contract"}
        assert canonical_json(result) == canonical_json(pipeline.validate(payload))
    assert codes(pipeline.ingest(b" " * (MAX_JSON_BYTES + 1), write_token=token)) == {"input_limit"}
    assert not pipeline.snapshot().claims


def test_concurrent_batch_writers_cannot_replace_existing_record(cortex):
    _, _, token, pipeline, _, body = cortex
    first = json.dumps(body)
    body["evidence"][0]["metadata"]["attempt"] = "other"
    second = json.dumps(body)
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = pool.map(lambda data: pipeline.ingest(data, write_token=token), (first, second))
    assert {a.outcome, b.outcome} == {"VALIDATED", "REJECTED"}
    assert {"identity_conflict"} in [codes(a), codes(b)]
    assert len(pipeline.snapshot().claims) == 3


def test_reference_limits_and_truncated_errors_preserve_rejection(cortex):
    _, _, _, _, _, body = cortex
    sample = body["claims"][0]["record"]
    too_many = [f"missing:{index}" for index in range(65)]
    sample["evidence_ids"] = too_many
    assert codes(send(cortex)) == {"invalid_contract"}
    sample["evidence_ids"] = too_many[:64]
    claims = [{"record": dict(sample, claim_id=f"synthetic:unresolved-{idx}")} for idx in range(3)]
    claims.append(
        {"record": dict(sample, claim_id="synthetic:illegal", epistemic_status="accepted")}
    )
    failed = send(cortex, claims=claims)
    assert failed.outcome == "REJECTED"
    assert failed.diagnostics_truncated and len(failed.diagnostics) == 128
    assert all(item.severity == "warning" for item in failed.diagnostics)


def test_corpus_byte_budget_applies_across_batches(cortex, monkeypatch):
    _, bundle, token, pipeline, _, _ = cortex
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"
    before = pipeline.snapshot()
    example = before.evidence[0].model_dump(mode="json")
    example["record"]["evidence_id"] = "synthetic:extra-evidence"
    monkeypatch.setattr("aion.cortex.pipeline.MAX_CORPUS_BYTES", 1000)
    assert codes(after_commit(cortex, evidence=[example])) == {"input_limit"}
    assert pipeline.snapshot() == before


def test_resolved_reference_can_have_unverified_integrity(cortex):
    *_, body = cortex
    for item in body["evidence"]:
        item.pop("content")
    decision = send(cortex)
    assert decision.outcome == "VALIDATED"
    assert all(
        item.reference == "verified" and item.integrity == "unverified"
        for item in decision.evidence
    )
    dependency_map = {item.claim_id: list(item.evidence_ids) for item in decision.claim_evidence}
    assert dependency_map == {
        item["record"]["claim_id"]: item["record"]["evidence_ids"] for item in body["claims"]
    }


def test_conflicting_evidence_retry_preserves_failed_integrity(cortex):
    _, bundle, token, pipeline, _, body = cortex
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"
    before = pipeline.snapshot()
    evidence_id = body["evidence"][0]["record"]["evidence_id"]
    body["evidence"][0]["content"] = "tampered retry"
    result = send(cortex)
    assert result.outcome == "REJECTED"
    assert {"identity_conflict", "digest_mismatch"} <= codes(result)
    matching = [item for item in result.evidence if item.evidence_id == evidence_id]
    assert len(matching) == 1 and matching[0].integrity == "failed"
    assert pipeline.snapshot() == before
