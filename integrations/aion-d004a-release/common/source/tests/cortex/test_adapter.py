import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aion.cortex.adapter import check_adapter
from aion.cortex.limits import MAX_TURTLE_BYTES
from aion.schemas import CORTEX_CONTRACTS, schema_text

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "domains" / "fixtures"


def test_cli_valid_and_actionable_malformed():
    for folder, expected in ((FIXTURES / "library" / "cortex", 0), (FIXTURES / "malformed", 2)):
        call = subprocess.run(
            [sys.executable, "-m", "aion", "validate-adapter", str(folder)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert call.returncode == expected, call.stderr
        result = json.loads(call.stdout)
        if expected == 0:
            assert result["outcome"] == "VALIDATED" and not result["diagnostics"]
        else:
            assert result["outcome"] == "REJECTED"
            by_code = {item["code"]: item for item in result["diagnostics"]}
            assert {
                "digest_mismatch",
                "invalid_domain_range",
                "unresolved_evidence",
            } <= by_code.keys()
            for problem in by_code.values():
                assert problem["handling"] and problem["severity"] and problem["ontology_version"]
                assert problem["record_id"] and problem["evidence_ids"]


@pytest.mark.parametrize(
    "change", ("version", "digest", "namespace", "missing", "oversized", "linked", "promised_shape")
)
def test_invalid_adapter_inputs(tmp_path, change):
    src = FIXTURES / "garden" / "cortex"
    dst = tmp_path / "adapter"
    shutil.copytree(src, dst)
    path = dst / "cortex-manifest.json"
    manifest = json.loads(path.read_bytes())
    ontology = dst / "ontology.ttl"
    if change == "version":
        manifest["schema_version"] = "1.0"
        code = "invalid_contract"
    elif change == "digest":
        ontology.write_bytes(ontology.read_bytes() + b"# modified")
        code = "digest_mismatch"
    elif change == "namespace":
        manifest["namespace"] = "https://foreign.example/no/"
        code = "namespace_collision"
    elif change == "missing":
        (dst / "records.json").unlink()
        code = "file_error"
    elif change == "oversized":
        ontology.write_bytes(b"#" * (MAX_TURTLE_BYTES + 1))
        code = "input_limit"
    elif change == "promised_shape":
        manifest["required_cardinalities"][0]["maximum"] = 3
        code = "invalid_ontology"
    else:
        ontology.unlink()
        ontology.symlink_to(src / "ontology.ttl")
        code = "file_error"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    result = check_adapter(dst)
    assert result.outcome == "REJECTED"
    assert result.diagnostics[0].code == code


@pytest.mark.parametrize("model", CORTEX_CONTRACTS, ids=lambda model: model.__name__)
def test_v2_examples_round_trip_and_match_schemas(model):
    name = model.__name__
    path = ROOT / "schemas" / "v2" / f"{name}.schema.json"
    example = ROOT / "docs" / "contracts" / "examples-v2" / f"{name}.json"
    assert path.read_text(encoding="utf-8") == schema_text(model, "v2")
    record = model.from_json(example.read_bytes())
    assert model.from_json(record.model_dump_json()) == record
