import json
from datetime import UTC
from pathlib import Path

import pytest

from aion.contracts import ClaimRecord, EntityRecord, canonical_json
from aion.schemas import CONTRACTS, schema_text

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "docs" / "contracts" / "examples"


@pytest.mark.parametrize("model", CONTRACTS, ids=lambda model: model.__name__)
def test_public_schema_matches_model_and_example_round_trips(model):
    name = model.__name__
    schema = ROOT / "schemas" / "v1" / f"{name}.schema.json"
    assert schema.read_text(encoding="utf-8") == schema_text(model)
    assert json.loads(schema.read_bytes())["$id"] == f"urn:aion:schema:v1:{name}"
    record = model.from_json((EXAMPLES / f"{name}.json").read_bytes())
    assert model.from_json(canonical_json(record)) == record


@pytest.mark.parametrize(
    "timestamp",
    (
        "tomorrow",
        "2026-01-06T12:00:00",
        "2026-02-30T12:00:00Z",
        "2026-01-06T12:00:00+03:99",
        "2026-01-06T12:00:00-00:00",
        "2026-01-06T12:00:00.1234567Z",
        "0001-01-01T00:00:00+01:00",
        1767700800,
    ),
)
def test_malformed_timestamp_rejected_at_ingestion(system, timestamp):
    _, scenario, store, pipeline = system
    data = scenario.claims[0].model_dump(mode="json")
    data["transaction_time"]["recorded_at"] = timestamp
    check = pipeline.submit_claim(json.dumps(data))
    assert check.outcome == "invalid"
    assert check.diagnostics[0].path == ("transaction_time", "recorded_at")
    assert not store.snapshot().list_claims()


def test_explicit_unknown_validity_and_canonical_timezone(system):
    _, scenario, _, pipeline = system
    claim = scenario.claims[0]
    body = claim.model_dump(mode="json")
    assert body["valid_time"] == {"kind": "unknown"}
    body["transaction_time"]["recorded_at"] = "2026-01-06T17:30:00+05:30"
    equivalent = ClaimRecord.from_json(json.dumps(body, sort_keys=True, indent=2))
    assert equivalent.transaction_time.recorded_at.tzinfo is UTC
    assert canonical_json(equivalent) == canonical_json(claim)
    assert pipeline.submit_claim(equivalent).outcome == "valid"
    del body["valid_time"]
    assert pipeline.submit_claim(json.dumps(body)).outcome == "invalid"


@pytest.mark.parametrize(
    ("start", "end", "outcome"),
    (
        (None, None, "invalid"),
        ("2020-01-01T00:00:00Z", None, "valid"),
        (None, "2020-01-02T00:00:00Z", "valid"),
        ("2020-01-02T00:00:00Z", "2020-01-02T01:00:00+01:00", "invalid"),
        ("2020-01-02T00:00:00Z", "2020-01-01T00:00:00Z", "invalid"),
        ("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z", "valid"),
    ),
)
def test_valid_time_interval(system, start, end, outcome):
    _, scenario, _, pipeline = system
    body = scenario.claims[0].model_dump(mode="json")
    body["valid_time"] = {"kind": "known", "start": start, "end": end}
    assert pipeline.submit_claim(json.dumps(body)).outcome == outcome


def test_duplicate_json_members_are_rejected(system):
    _, _, _, pipeline = system
    check = pipeline.submit_entity(
        '{"schema_version":"1.0","entity_id":"one","entity_id":"two","type_id":"urn:fixture:type"}'
    )
    assert check.outcome == "invalid"
    assert "duplicate JSON member" in check.diagnostics[0].message


@pytest.mark.parametrize(
    "type_id", ["missing-prefix", "urn:bad space", "https://", "https://example.test/%qq"]
)
def test_malformed_semantic_identifiers_rejected(type_id):
    with pytest.raises(ValueError):
        EntityRecord(schema_version="1.0", entity_id="synthetic:test:item", type_id=type_id)


def test_source_fingerprint_is_mandatory(system):
    _, scenario, _, pipeline = system
    body = scenario.evidence[0].model_dump(mode="json")
    body["source_fingerprint"] = {}
    assert pipeline.submit_evidence(json.dumps(body)).outcome == "invalid"


def test_unpaired_surrogates_in_typed_payload_rejected(system):
    _, scenario, _, pipeline = system
    evidence = scenario.evidence[0].model_copy(update={"excerpt": "\ud800"})
    assert pipeline.submit_evidence(evidence).diagnostics[0].code == "invalid_payload"
