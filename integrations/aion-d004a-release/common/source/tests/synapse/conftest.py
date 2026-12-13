from pathlib import Path

import pytest

from aion.synapse.fixtures import build_fixture

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(params=("library", "garden"))
def synthetic(request):
    return build_fixture(ROOT / "domains" / "fixtures" / request.param / "cortex")


@pytest.fixture
def reasoning(synthetic):
    fixture = synthetic
    registry, approve = fixture.approval()
    pin = registry.register(
        fixture.program.model_dump_json(), fixture.ontology, approval_token=approve
    )
    return fixture, registry, approve, pin
