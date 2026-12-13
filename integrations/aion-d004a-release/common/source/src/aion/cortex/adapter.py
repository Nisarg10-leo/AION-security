"""Shared adapter directory conformance entry point."""

from dataclasses import dataclass
from pathlib import Path

from .contracts import AdapterManifest, Code, ValidationDecision
from .decisions import Trace
from .limits import MAX_JSON_BYTES, MAX_TURTLE_BYTES, LimitExceeded, read_bounded
from .ontology import ProfileError, load_ontology
from .pipeline import CortexPipeline
from .registry import OntologyRegistry

MANIFEST = "cortex-manifest.json"
ONTOLOGY = "ontology.ttl"
RECORDS = "records.json"
ADAPTER_FILES = (MANIFEST, ONTOLOGY, RECORDS)


@dataclass(frozen=True, slots=True)
class AdapterBundle:
    manifest: AdapterManifest
    registry: OntologyRegistry
    records: bytes

    def pipeline(self, write_token: object) -> CortexPipeline:
        return CortexPipeline(
            self.registry,
            self.manifest.domain_id,
            self.manifest.provenance.ontology_version,
            write_token=write_token,
        )


def read_adapter(root: Path, registry: OntologyRegistry | None = None) -> AdapterBundle:
    manifest = _read_manifest(root)
    return _assemble(root, manifest, registry if registry is not None else OntologyRegistry())


def _read_manifest(root: Path) -> AdapterManifest:
    return AdapterManifest.from_json(read_bounded(root / MANIFEST, MAX_JSON_BYTES))


def _assemble(root: Path, manifest: AdapterManifest, catalog: OntologyRegistry) -> AdapterBundle:
    ontology = load_ontology(read_bounded(root / ONTOLOGY, MAX_TURTLE_BYTES), manifest)
    records = read_bounded(root / RECORDS, MAX_JSON_BYTES)
    catalog.register(manifest.domain_id, ontology)
    return AdapterBundle(manifest, catalog, records)


def check_adapter(root: Path) -> ValidationDecision:
    manifest = None
    try:
        manifest = _read_manifest(root)
        bundle = _assemble(root, manifest, OntologyRegistry())
    except (ValueError, OSError, RecursionError) as error:
        trace = (
            Trace(manifest.domain_id, manifest.provenance.ontology_version) if manifest else Trace()
        )
        code: Code = "invalid_contract"
        if isinstance(error, ProfileError):
            code = error.code
        elif isinstance(error, LimitExceeded):
            code = "input_limit"
        elif isinstance(error, OSError):
            code = "file_error"
        trace.problem(
            code,
            next(iter(str(error).splitlines()), type(error).__name__),
            "check the adapter manifest and required local files",
            target="ontology" if isinstance(error, ProfileError) else "adapter",
        )
        trace.step("contract", "adapter", None, 0)
        return trace.decision()
    return bundle.pipeline(object()).validate(bundle.records)
