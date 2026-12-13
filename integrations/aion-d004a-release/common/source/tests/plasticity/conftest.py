from pathlib import Path

import pytest

from aion.plasticity.fixtures import load

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(params=("library", "garden"))
def adaptation(request):
    return load(ROOT / "domains" / "fixtures" / request.param / "cortex")
