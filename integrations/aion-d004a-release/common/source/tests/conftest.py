from pathlib import Path

import pytest

from aion.contracts import DomainAdapterManifest
from aion.demo import Scenario
from aion.pipeline import KnowledgePipeline
from aion.semantic.turtle import load_turtle
from aion.store import MemoryKnowledgeStore

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(params=("library", "garden"))
def system(request):
    root = ROOT / "domains" / "fixtures" / request.param
    manifest = DomainAdapterManifest.from_json((root / "manifest.json").read_bytes())
    active = load_turtle((root / "ontology.ttl").read_bytes(), manifest)
    scenario = Scenario.from_json((root / "scenario.json").read_bytes())
    store = MemoryKnowledgeStore()
    pipeline = KnowledgePipeline(active, store, store)
    for record in scenario.evidence:
        assert pipeline.submit_evidence(record).outcome == "valid"
    for record in scenario.entities:
        assert pipeline.submit_entity(record).outcome == "valid"
    return active, scenario, store, pipeline
