"""Generate or verify the committed versioned AION JSON Schemas."""

import argparse
import json
from pathlib import Path

from .contracts import (
    ClaimRecord,
    Contract,
    DomainAdapterManifest,
    EntityRecord,
    EvidenceRecord,
    OntologyDefinition,
    OntologyMutation,
    ReasoningResult,
    StructuredTask,
    ValidationResult,
)
from .contracts.base import WireModel
from .cortex.contracts import AdapterManifest, CortexOntology, IngestionBatch, ValidationDecision
from .mnemosyne.contracts import (
    EventLog,
    KnowledgeDiff,
    KnowledgeSnapshot,
    TemporalQuery,
    TemporalTransaction,
)
from .plasticity.contracts import AdaptationReport, AdaptationRequest, CandidateSet, GapAssessment
from .synapse.contracts import Explanation, ReasoningView, RuleSet

CONTRACTS: tuple[type[Contract], ...] = (
    EntityRecord,
    EvidenceRecord,
    ClaimRecord,
    OntologyDefinition,
    OntologyMutation,
    ValidationResult,
    DomainAdapterManifest,
    StructuredTask,
    ReasoningResult,
)


CORTEX_CONTRACTS: tuple[type[WireModel], ...] = (
    AdapterManifest,
    CortexOntology,
    IngestionBatch,
    ValidationDecision,
)


TEMPORAL_CONTRACTS: tuple[type[WireModel], ...] = (
    TemporalTransaction,
    TemporalQuery,
    EventLog,
    KnowledgeSnapshot,
    KnowledgeDiff,
)


REASONING_CONTRACTS: tuple[type[WireModel], ...] = (RuleSet, ReasoningView, Explanation)


PLASTICITY_CONTRACTS: tuple[type[WireModel], ...] = (
    AdaptationRequest,
    GapAssessment,
    CandidateSet,
    AdaptationReport,
)


def schema_text(model: type[WireModel], version: str = "v1") -> str:
    schema = model.model_json_schema()
    schema["$id"] = f"urn:aion:schema:{version}:{model.__name__}"
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return json.dumps(schema, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, help="custom v1 output directory")
    parser.add_argument("--v2-directory", type=Path, help="custom v2 output directory")
    parser.add_argument("--v3-directory", type=Path, help="custom v3 output directory")
    parser.add_argument("--v4-directory", type=Path, help="custom v4 output directory")
    parser.add_argument("--v5-directory", type=Path, help="custom v5 output directory")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if all(
        item is None
        for item in (
            args.directory,
            args.v2_directory,
            args.v3_directory,
            args.v4_directory,
            args.v5_directory,
        )
    ):
        (
            args.directory,
            args.v2_directory,
            args.v3_directory,
            args.v4_directory,
            args.v5_directory,
        ) = (Path(f"schemas/v{number}") for number in (1, 2, 3, 4, 5))
    if args.directory is not None and not _publish(args.directory, "v1", CONTRACTS, args.check):
        return 1
    if args.v2_directory is not None and not _publish(
        args.v2_directory, "v2", CORTEX_CONTRACTS, args.check
    ):
        return 1
    if args.v3_directory is not None and not _publish(
        args.v3_directory, "v3", TEMPORAL_CONTRACTS, args.check
    ):
        return 1
    if args.v4_directory is not None and not _publish(
        args.v4_directory, "v4", REASONING_CONTRACTS, args.check
    ):
        return 1
    if args.v5_directory is not None and not _publish(
        args.v5_directory, "v5", PLASTICITY_CONTRACTS, args.check
    ):
        return 1
    return 0


def _publish(
    directory: Path, version: str, models: tuple[type[WireModel], ...], check: bool
) -> bool:
    if not check:
        directory.mkdir(parents=True, exist_ok=True)
    for model in models:
        path = directory / f"{model.__name__}.schema.json"
        expected = schema_text(model, version)
        if check:
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                print(f"Schema drift: {path}")
                return False
        else:
            path.write_text(expected, encoding="utf-8")
    print(f"{'Verified' if check else 'Generated'} {len(models)} {version} schemas")
    return True


if __name__ == "__main__":
    raise SystemExit(main())
