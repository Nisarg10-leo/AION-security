import subprocess
import sys
from pathlib import Path

import pytest

from aion.mnemosyne.contracts import KnowledgeSnapshot
from aion.schemas import TEMPORAL_CONTRACTS, schema_text

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "docs/contracts/examples-v3"


@pytest.mark.parametrize("model", TEMPORAL_CONTRACTS, ids=lambda model: model.__name__)
def test_v3_examples_match_schema_and_roundtrip(model):
    name = model.__name__
    artifact = ROOT / "schemas" / "v3" / f"{name}.schema.json"
    assert artifact.read_text(encoding="utf-8") == schema_text(model, "v3")
    content = model.from_json((EXAMPLES / f"{name}.json").read_bytes())
    assert model.from_json(content.model_dump_json()) == content


def test_query_cli_matches_recorded_snapshot_and_rejects_bad_export(tmp_path):
    args = [sys.executable, "-m", "aion", "temporal-query"]
    query = str(EXAMPLES / "TemporalQuery.json")
    expected = KnowledgeSnapshot.from_json((EXAMPLES / "KnowledgeSnapshot.json").read_bytes())
    result = subprocess.run(
        [*args, str(EXAMPLES / "EventLog.json"), query], capture_output=True, check=True
    )
    assert KnowledgeSnapshot.from_json(result.stdout) == expected
    bad = tmp_path / "untrusted-log.json"
    bad.write_bytes(b'{"schema_version":"3.0","schema_version":"3.0"}')
    rejected = subprocess.run([*args, str(bad), query], capture_output=True, check=False)
    assert rejected.returncode == 2
    assert not rejected.stdout and b"Historical query rejected" in rejected.stderr
