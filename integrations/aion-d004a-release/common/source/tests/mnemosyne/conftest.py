from pathlib import Path

import pytest

from aion.mnemosyne.fixtures import read_scenario

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(params=("library", "garden"))
def scenario(request):
    return read_scenario(ROOT / "domains" / "fixtures" / request.param / "cortex")
