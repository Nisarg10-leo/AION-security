"""Additive RDF/SHACL declarations and approved NEXUS-v1 rules."""

from hashlib import sha256
from pathlib import Path
from typing import Literal

from aion.contracts import canonical_json
from aion.cortex.adapter import read_adapter
from aion.cortex.contracts import AdapterManifest, IngestionBatch
from aion.cortex.limits import read_bounded
from aion.cortex.ontology import load_ontology
from aion.cortex.registry import OntologyIndex, index_ontology
from aion.domains.cybersecurity.domain import DOMAIN, term
from aion.domains.veritas.vocabulary import base_batch
from aion.domains.veritas.vocabulary import program as veritas_program
from aion.synapse.contracts import Atom, Rule, RuleSet, Variable, VariableType

VERSION = term("nexus-v1")
POLICY = "nexus:shared-defensive-assurance:1"
# Every named role except the documented optional relations is exactly one.
SPEC: dict[str, tuple[tuple[str, str, Literal["one", "many"]], ...]] = {
    "CombinedExposureAssessment": (
        ("combinedFirst", "ExposureAssessment", "one"),
        ("combinedSecond", "ExposureAssessment", "one"),
        ("combinedDeployment", "Deployment", "one"),
        ("combinedAsset", "BusinessAsset", "one"),
        ("combinedConfiguration", "string", "one"),
        ("combinedProtectiveControl", "SecurityControl", "many"),
        ("combinedAffectsDecision", "RiskAcceptanceDecision", "many"),
        ("combinedSupportedBy", "JointExposureRequirement", "many"),
    ),
    "JointExposureRequirement": (
        ("jointForAssessment", "CombinedExposureAssessment", "one"),
        ("jointFirst", "ExposureAssessment", "one"),
        ("jointSecond", "ExposureAssessment", "one"),
        ("jointCondition", "ExposureCondition", "one"),
        ("jointHasWitness", "CombinedExposureEvidence", "many"),
    ),
    "ExposureCondition": (
        ("conditionDeployment", "Deployment", "one"),
        ("conditionAsset", "BusinessAsset", "one"),
        ("conditionConfiguration", "string", "one"),
        ("conditionKind", "string", "one"),
        ("conditionHasWitness", "CombinedExposureEvidence", "many"),
    ),
    "CombinedExposureEvidence": (
        ("witnessForCondition", "ExposureCondition", "one"),
        ("witnessFamily", "string", "one"),
        ("witnessDisposition", "string", "many"),
    ),
}
OUTPUT = frozenset(
    {
        "nexusEligibleMember",
        "conditionHasWitness",
        "jointHasWitness",
        "combinedSupportedBy",
    }
)
NEXUS_TERMS = frozenset(term(name) for specs in SPEC.values() for name, *_ in specs)
FINGERPRINT = "704a2b141fc4ceeb3ae6b83c311f54700e320ba0e1d8e032a81da9c2b9e74afc"


def delta() -> str:
    lines = [
        "# NEXUS additive local ontology.",
        "d:nexusEligibleMember a owl:ObjectProperty ; rdfs:domain d:ExposureAssessment ; rdfs:range d:BusinessAsset .",
    ]
    for name, terms in SPEC.items():
        lines.append(f"d:{name} a owl:Class ; rdfs:subClassOf d:IdentifiedThing .")
        paths = []
        for prop, target, card in terms:
            literal = target == "string"
            kind = "DatatypeProperty" if literal else "ObjectProperty"
            iri = f"xsd:{target}" if literal else f"d:{target}"
            lines.append(f"d:{prop} a owl:{kind} ; rdfs:domain d:{name} ; rdfs:range {iri} .")
            if card == "one":
                paths.append(f"  sh:property [ sh:path d:{prop} ; sh:minCount 1 ; sh:maxCount 1 ]")
            elif prop == "witnessDisposition":
                # A source observation may be withdrawn, while the record remains archived.
                paths.append(f"  sh:property [ sh:path d:{prop} ; sh:maxCount 1 ]")
        lines.append(
            " ;\n".join((f"d:Nexus{name}Shape a sh:NodeShape ; sh:targetClass d:{name}", *paths))
            + " ."
        )
    return "\n".join(lines) + "\n"


def program(index: OntologyIndex) -> RuleSet:
    def rule(
        name: str,
        typed: dict[str, str],
        head: tuple[str, str, str],
        *body: tuple[str, str, str],
    ) -> Rule:
        from aion.domains.cybersecurity.sample import lit

        def atom(parts: tuple[str, str, str]) -> Atom:
            predicate, subject, obj = parts
            return Atom(
                predicate_id=term(predicate),
                subject=Variable(kind="variable", name=subject),
                object=lit(obj[1:]) if obj.startswith("=") else Variable(kind="variable", name=obj),
            )

        return Rule(
            rule_id=name,
            version="1",
            provenance="NEXUS approved scoped defensive policy",
            variables=tuple(VariableType(name=k, type_id=term(v)) for k, v in typed.items()),
            body=tuple(map(atom, body)),
            head=atom(head),
        )

    base = veritas_program(index)
    own = (
        rule(
            "NX01-member",
            {"x": "ExposureAssessment", "v": "PackageVersion", "a": "BusinessAsset"},
            ("nexusEligibleMember", "x", "a"),
            ("assessmentHasAffectedRelease", "x", "v"),
            ("assessmentHasVerifiedAsset", "x", "a"),
            ("assessmentPrerequisite", "x", "=known"),
        ),
        rule(
            "NX02-witness",
            {"c": "ExposureCondition", "e": "CombinedExposureEvidence"},
            ("conditionHasWitness", "c", "e"),
            ("witnessForCondition", "e", "c"),
            ("witnessDisposition", "e", "=confirmed"),
        ),
        rule(
            "NX03-conjunction",
            {
                "r": "JointExposureRequirement",
                "x": "ExposureAssessment",
                "y": "ExposureAssessment",
                "a": "BusinessAsset",
                "c": "ExposureCondition",
                "e": "CombinedExposureEvidence",
            },
            ("jointHasWitness", "r", "e"),
            ("jointFirst", "r", "x"),
            ("jointSecond", "r", "y"),
            ("nexusEligibleMember", "x", "a"),
            ("nexusEligibleMember", "y", "a"),
            ("jointCondition", "r", "c"),
            ("conditionHasWitness", "c", "e"),
        ),
        rule(
            "NX04-support",
            {
                "r": "JointExposureRequirement",
                "k": "CombinedExposureAssessment",
                "e": "CombinedExposureEvidence",
            },
            ("combinedSupportedBy", "k", "r"),
            ("jointForAssessment", "r", "k"),
            ("jointHasWitness", "r", "e"),
        ),
    )
    return RuleSet(
        schema_version="4.0",
        rule_set_id="cybersecurity:nexus",
        version="1",
        domain_id=DOMAIN,
        ontology_version=VERSION,
        ontology_fingerprint=index.fingerprint,
        rules=(*base.rules, *own),
    )


def generate(parent: Path, root: Path) -> str:
    raw = (
        (parent / "ontology.ttl")
        .read_text()
        .replace(
            "owl:versionIRI d:veritas-v1",
            "owl:versionIRI d:nexus-v1",
        )
        .rstrip()
        + "\n\n"
        + delta()
    )
    ontology = raw.encode()
    upstream = AdapterManifest.from_json((parent / "cortex-manifest.json").read_bytes())
    manifest = upstream.model_copy(
        update={
            "provenance": upstream.provenance.model_copy(
                update={
                    "adapter_id": "cybersecurity-nexus",
                    "ontology_version": VERSION,
                    "ontology_sha256": sha256(ontology).hexdigest(),
                }
            ),
            "required_cardinalities": (),
        }
    )
    index = index_ontology(load_ontology(ontology, manifest))
    manifest = manifest.model_copy(
        update={
            "required_cardinalities": index.ontology.cardinalities,
            "protected_ids": tuple(sorted(index.predicates)),
        }
    )
    index = index_ontology(load_ontology(ontology, manifest))
    batch = base_batch()
    batch = IngestionBatch(
        schema_version="2.0",
        ontology_version=VERSION,
        entities=batch.entities,
        evidence=batch.evidence,
        claims=tuple(
            item.model_copy(
                update={
                    "record": item.record.model_copy(update={"ontology_version": VERSION}),
                }
            )
            for item in batch.claims
        ),
    )
    root.mkdir(exist_ok=True)
    (root / "ontology.ttl").write_bytes(ontology)
    (root / "nexus-delta.ttl").write_text(
        "@prefix d: <https://aion.example/cybersecurity/> .\n"
        "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n"
        "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
        "@prefix sh: <http://www.w3.org/ns/shacl#> .\n\n" + delta(),
    )
    (root / "cortex-manifest.json").write_bytes(canonical_json(manifest))
    (root / "records.json").write_bytes(canonical_json(batch))
    (root / "rules.json").write_bytes(canonical_json(program(index)))
    return index.fingerprint


def checked_index(root: Path) -> OntologyIndex:
    adapter = read_adapter(root)
    index = adapter.registry.resolve(DOMAIN, VERSION)
    if index.fingerprint != FINGERPRINT:
        raise ValueError("NEXUS requires the reviewed ontology fingerprint")
    if adapter.pipeline(object()).validate(adapter.records).outcome != "VALIDATED":
        raise ValueError("NEXUS adapter failed CORTEX validation")
    if RuleSet.from_json(read_bounded(root / "rules.json", RuleSet.max_wire_bytes)) != program(
        index
    ):
        raise ValueError("NEXUS requires the approved rule program")
    return index
