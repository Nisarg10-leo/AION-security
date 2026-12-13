from pathlib import Path

import pytest

from aion.schemas import REASONING_CONTRACTS, schema_text

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("model", REASONING_CONTRACTS, ids=lambda cls: cls.__name__)
def test_v4_examples_and_schema_match(model):
    name = model.__name__
    schema = ROOT / "schemas" / "v4" / f"{name}.schema.json"
    sample = ROOT / "docs/contracts/examples-v4" / f"{name}.json"
    assert schema.read_text(encoding="utf-8") == schema_text(model, "v4")
    example = model.from_json(sample.read_bytes())
    assert model.from_json(example.model_dump_json()) == example


def test_imported_supported_view_requires_grounded_justification():
    import json

    from aion.synapse.contracts import ReasoningView

    original = ROOT / "docs" / "contracts" / "examples-v4" / "ReasoningView.json"
    payload = json.loads(original.read_bytes())
    payload["conclusions"][0]["justification_ids"] = []
    with pytest.raises(ValueError, match="require justifications"):
        ReasoningView.from_json(json.dumps(payload))
