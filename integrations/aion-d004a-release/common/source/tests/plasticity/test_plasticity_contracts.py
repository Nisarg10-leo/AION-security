from pathlib import Path

import pytest

from aion.schemas import PLASTICITY_CONTRACTS, schema_text

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("model", PLASTICITY_CONTRACTS, ids=lambda item: item.__name__)
def test_v5_schema_samples_are_canonical_roundtrips(model):
    name = model.__name__
    path = ROOT / "schemas" / "v5" / f"{name}.schema.json"
    example = ROOT / "docs" / "contracts" / "examples-v5" / f"{name}.json"
    assert path.read_text(encoding="utf-8") == schema_text(model, "v5")
    instance = model.from_json(example.read_bytes())
    assert model.from_json(instance.model_dump_json()) == instance


def test_independent_qualified_reference_requires_all_three_roles():
    from aion.contracts.knowledge import EntityReference, TypedLiteral
    from aion.plasticity.reference_fixture import accepts, load_reference

    index, _ = load_reference(ROOT / "domains" / "fixtures" / "plasticity" / "reference.ttl")
    left, right = (
        EntityReference(kind="entity", entity_id=identifier)
        for identifier in ("fixture:left", "fixture:right")
    )
    boolean = TypedLiteral(
        kind="literal", datatype="http://www.w3.org/2001/XMLSchema#boolean", value="true"
    )
    witness = (("subject", left), ("object", right), ("booleanQualifier", boolean))
    assert accepts(index, witness)
    assert not accepts(index, witness[:-1])
    assert not accepts(index, (*witness[:-1], ("booleanQualifier", right)))
