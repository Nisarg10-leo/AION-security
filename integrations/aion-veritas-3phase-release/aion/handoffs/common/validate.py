"""Independently validate the published JSON schemas and the exported fixture instances."""

import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator, RefResolver


def read(path):
    return json.loads(path.read_bytes())


def validate(source, package):
    schema = source / "schemas"
    common = package / "common"
    d001 = source / "domains/cybersecurity"
    veritas = d001 / "veritas"
    count = 0

    def item(spec, data):
        nonlocal count
        validator = Draft202012Validator(read(spec))
        validator.validate(data)
        count += 1

    def governed(version, contract, path):
        item(schema / f"v{version}" / f"{contract}.schema.json", read(path))

    for path in sorted(schema.glob("*/*.schema.json")):
        Draft202012Validator.check_schema(read(path))
    for directory, version in (("examples", 1), *[(f"examples-v{n}", n) for n in range(2, 6)]):
        for path in sorted((source / "docs/contracts" / directory).glob("*.json")):
            governed(version, path.stem, path)
    for root in (d001, veritas, *sorted((source / "domains/fixtures").glob("*/cortex"))):
        governed(2, "AdapterManifest", root / "cortex-manifest.json")
        governed(2, "IngestionBatch", root / "records.json")
        manifest, batch = read(root / "cortex-manifest.json"), read(root / "records.json")
        item(schema / "v1/DomainAdapterManifest.schema.json", manifest["provenance"])
        for name, model in (
            ("entities", "EntityRecord"),
            ("evidence", "EvidenceRecord"),
            ("claims", "ClaimRecord"),
        ):
            for row in batch[name]:
                item(schema / "v1" / f"{model}.schema.json", row["record"])
    for path in sorted((d001 / "examples").glob("*.json")):
        expected = {
            "EventLog": "EventLog",
            "HistoricalQuery": "TemporalQuery",
            "CurrentQuery": "TemporalQuery",
        }
        governed(3, expected.get(path.stem, "TemporalTransaction"), path)
    for path in sorted((d001 / "evolution").glob("*.json")):
        governed(5, "AdaptationRequest", path)
    for path in sorted((d001 / "results").glob("*.json")):
        if "evolution" in path.name:
            governed(5, "AdaptationReport", path)
        elif "reasoning" in path.name:
            governed(4, "ReasoningView", path)
        elif "conformance" in path.name:
            governed(2, "ValidationDecision", path)
        elif "proof" in path.name:
            governed(4, "Explanation", path)
    for root, name in ((d001, "rules/d001.json"), (veritas, "rules.json")):
        governed(4, "RuleSet", root / name)
    for path in sorted((veritas / "events").glob("*.json")):
        governed(3, "TemporalTransaction", path)
    for path in ("integration/EventLog.json", "prevent/EventLog.json"):
        governed(3, "EventLog", veritas / path)
    integration = veritas / "integration"
    operations = read(integration / "Operations.schema.json")
    for request in sorted(integration.glob("*.request.json")):
        op = read(request)["query"]["op"]
        response = request.with_name(request.name.replace(".request.", ".response."))
        for side, path in (("request", request), ("response", response)):
            resolver = RefResolver((integration / "Operations.schema.json").as_uri(), operations)
            Draft202012Validator({"$ref": f"#/$defs/{op}_{side}"}, resolver=resolver).validate(
                read(path)
            )
            count += 1
    prevent = veritas / "prevent"
    item(prevent / "Catalog.schema.json", read(prevent / "catalog.json"))
    for stage in ("before", "after"):
        item(prevent / "GateRequest.schema.json", read(prevent / f"gate-{stage}.request.json"))
        item(prevent / "GateResult.schema.json", read(prevent / f"gate-{stage}.response.json"))
    for row in read(prevent / "results.json")["guardrail_history"]:
        item(prevent / "Guardrail.schema.json", row)
    for path in sorted((common / "schemas").glob("*.schema.json")):
        Draft202012Validator.check_schema(read(path))
    extra = package / "person-5" / "examples"
    if extra.exists():
        for path in sorted(extra.glob("*.json")):
            side = "Request" if path.name.endswith(".request.json") else "Response"
            item(common / "schemas" / f"Dashboard{side}.schema.json", read(path))
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("common/source"))
    parser.add_argument("--package", type=Path, default=Path("."))
    args = parser.parse_args()
    print(f"Verified {validate(args.source.resolve(), args.package.resolve())} JSON instances.")
