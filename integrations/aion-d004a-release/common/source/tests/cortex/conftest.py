import json
from pathlib import Path

import pytest

from aion.cortex.adapter import read_adapter

ROOT = Path(__file__).resolve().parents[2] / "domains" / "fixtures"


@pytest.fixture(params=("library", "garden"))
def cortex(request):
    directory = ROOT / request.param / "cortex"
    bundle = read_adapter(directory)
    token = object()
    pipeline = bundle.pipeline(token)
    index = bundle.registry.resolve(request.param, bundle.manifest.provenance.ontology_version)
    body = json.loads(bundle.records)
    return directory, bundle, token, pipeline, index, body
