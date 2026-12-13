"""Verify P2 data with the frozen Core while retaining its own temporal history."""

import json
import sys
from collections import Counter

from aion.domains.veritas.prevent import Catalog
from aion.mnemosyne.contracts import TemporalTransaction
from aion.mnemosyne.store import EventLog, TemporalStore, log_checksum
from jsonschema import Draft202012Validator

from .service import CORE, FIXTURES, ROOT, load

P2_ROOT = ROOT / "contributions/p2"
HANDOFF = FIXTURES / "p2/aion_handoff_p2"


def verify_data():
    sys.path.insert(0, str(P2_ROOT))
    from src.validation.validate_aion_handoff import (
        validate_with_aion_engine,
        validate_with_json_schemas,
    )

    schemas = validate_with_json_schemas(HANDOFF)
    for path in sorted((P2_ROOT / "config/aion_contracts/schemas").glob("v*/*.json")):
        authority = CORE / "schemas" / path.parent.name / path.name
        if authority.is_file() and load(authority) != load(path):
            raise ValueError(f"P2 contract differs from frozen Core at {path.name}")
    verified = validate_with_aion_engine(HANDOFF)
    if verified.get("status") != "PASS":
        raise ValueError("P2 engine validation did not complete")
    catalog_path = HANDOFF / "prevent_catalog.json"
    Draft202012Validator(
        load(CORE / "domains/cybersecurity/veritas/prevent/Catalog.schema.json")
    ).validate(load(catalog_path))
    Catalog.from_json(catalog_path.read_bytes())
    authority = object()
    ledger = TemporalStore("cybersecurity", write_token=authority)
    rows = []
    for path in sorted((HANDOFF / "transactions").glob("*.json")):
        wire = path.read_bytes()
        tx = TemporalTransaction.from_json(wire)
        accepted = ledger.commit(
            wire, actor_id="person2-data-engineering", write_token=authority
        )
        rows.append(
            {
                "file": path.name,
                "request_id": tx.request_id,
                "sequence": accepted.sequence,
                "source_operations": dict(Counter(r.type for r in tx.operations)),
                "accepted_events": len(accepted.events),
            }
        )
    wire = ledger.export_log()
    log = EventLog.from_json(wire)
    assert log_checksum(log) == log.content_sha256
    replay = TemporalStore("cybersecurity", write_token=authority)
    replay.replay(wire, write_token=authority)
    if replay.export_log() != wire:
        raise RuntimeError("P2 history failed replay parity")
    inventory = load(HANDOFF / "handoff_summary.json")
    data = {
        "mode": "SOURCE_GROUNDED_P2",
        "schemas": schemas,
        "validation": verified,
        "inventories": {
            n: inventory[n] for n in ("d001_batch_counts", "veritas_batch_counts")
        },
        "transactions": rows,
        "replayed_archive": True,
        "freshness": load(FIXTURES / "p2/freshness_check.json"),
        "redistribution": "Lightweight handoff and source attribution only. Full normalized datasets are absent.",
        "reported_pipeline_counts": {
            "OSV": 2670858,
            "NVD": 444546,
            "CWE": 1477,
            "ATT&CK": 31975,
        },
    }
    return data


if __name__ == "__main__":
    print(json.dumps(verify_data(), indent=2, sort_keys=True))
