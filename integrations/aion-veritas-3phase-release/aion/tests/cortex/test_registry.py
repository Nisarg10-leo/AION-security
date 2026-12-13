from hashlib import sha256
from itertools import permutations

import pytest

from aion.cortex.contracts import Cardinality, Subclass
from aion.cortex.ontology import ProfileError, load_ontology
from aion.cortex.registry import OntologyRegistry, compare, index_ontology


def turtle(directory, bundle, transform):
    data = transform((directory / "ontology.ttl").read_bytes())
    provenance = bundle.manifest.provenance.model_copy(
        update={"ontology_sha256": sha256(data).hexdigest()}
    )
    manifest = bundle.manifest.model_copy(update={"provenance": provenance})
    return load_ontology(data, manifest)


def test_subclass_fingerprints_are_independent_of_statement_order_and_bnodes(cortex):
    directory, bundle, _, _, index, _ = cortex
    original = (directory / "ontology.ttl").read_bytes()
    prefixes = b"\n".join(line for line in original.splitlines() if line.startswith(b"@prefix"))
    nodes = b"\n".join(
        line for line in original.splitlines() if line and not line.startswith((b"@prefix", b"#"))
    )
    base, shape, extra = (
        nodes.split(b"ex:PresenceShape", maxsplit=1)[0],
        b"ex:PresenceShape"
        + nodes.split(b"ex:PresenceShape", maxsplit=1)[1].rsplit(
            b"ex:alternateLocation", maxsplit=1
        )[0],
        b"ex:alternateLocation" + nodes.rsplit(b"ex:alternateLocation", maxsplit=1)[1],
    )
    for order in permutations((base, shape, extra)):
        decoded = turtle(directory, bundle, lambda _: b"\n".join((prefixes, *order)))
        assert index_ontology(decoded).fingerprint == index.fingerprint
    (edge,) = index.ontology.subclasses
    assert index.ancestors[edge.child] == frozenset({edge.child, edge.parent})


@pytest.mark.parametrize(
    "invalid", ("cycle", "unknown_parent", "contradictory_inheritance", "contradictory_cardinality")
)
def test_registry_rejects_invalid_hierarchy(cortex, invalid):
    _, _, _, _, index, _ = cortex
    (edge,) = index.ontology.subclasses
    if invalid == "cycle":
        update = {"subclasses": (edge, Subclass(child=edge.parent, parent=edge.child))}
        message = "circular"
    elif invalid == "unknown_parent":
        update = {"subclasses": (Subclass(child=edge.child, parent="urn:fixture:absent"),)}
        message = "declared"
    elif invalid == "contradictory_inheritance":
        (disjoint,) = index.ontology.disjoint_classes
        opposite = disjoint.right if disjoint.left == edge.parent else disjoint.left
        update = {"subclasses": (edge, Subclass(child=edge.child, parent=opposite))}
        message = "disjoint"
    else:
        parent_constraint = next(item for item in index.ontology.cardinalities if item.maximum == 1)
        rule = Cardinality(
            class_id=edge.child, predicate_id=parent_constraint.predicate_id, minimum=2
        )
        update = {"cardinalities": (*index.ontology.cardinalities, rule)}
        message = "cardinalities"
    with pytest.raises(ProfileError, match=message):
        index_ontology(index.ontology.model_copy(update=update))


@pytest.mark.parametrize(
    "triple",
    (
        b"ex:ontology owl:imports <https://invalid.example/never-fetch> .",
        b"ex:ontology owl:equivalentClass ex:ontology .",
        b'ex:PresenceShape sh:sparql "SELECT * WHERE {}" .',
        b"ex:PresenceShape sh:property [ sh:path ex:alternateLocation ; sh:minCount 1 ; sh:severity sh:Warning ] .",
    ),
)
def test_local_loader_explicitly_rejects_unsupported_constructs(cortex, triple):
    directory, bundle, _, _, _, _ = cortex
    with pytest.raises(ProfileError) as error:
        turtle(directory, bundle, lambda data: data + b"\n" + triple)
    assert error.value.code == "unsupported_construct"


def test_registry_replay_cross_domain_collision_and_change_report(cortex):
    _, bundle, _, _, index, _ = cortex
    domain = bundle.manifest.domain_id
    registry = OntologyRegistry()
    assert registry.register(domain, index.ontology).fingerprint == index.fingerprint
    assert registry.register(domain, index.ontology) is registry.resolve(
        domain, index.ontology.definition.version
    )
    with pytest.raises(ProfileError, match="overlaps domain"):
        registry.register("foreign", index.ontology)
    with pytest.raises(ProfileError, match="unregistered"):
        registry.resolve("foreign", index.ontology.definition.version)

    namespace = index.ontology.namespace
    alternate = namespace + "alternateLocation"
    base_definition = index.ontology.definition
    removed = tuple(item for item in base_definition.predicates if item.predicate_id != alternate)
    candidate = index.ontology.model_copy(
        update={
            "definition": base_definition.model_copy(
                update={
                    "version": namespace + "new-version",
                    "predicates": removed,
                }
            )
        }
    )
    with pytest.raises(ProfileError, match="different fingerprint"):
        registry.register(
            domain,
            candidate.model_copy(
                update={
                    "definition": candidate.definition.model_copy(
                        update={"version": base_definition.version}
                    )
                }
            ),
        )
    next_index = registry.register(domain, candidate)
    assert compare(index, next_index).removed == (f"predicate {alternate}",)
    assert compare(next_index, index).added == (f"predicate {alternate}",)
    assert registry.resolve(domain, base_definition.version).fingerprint == index.fingerprint


def test_protected_constraint_changes_rejected(cortex):
    _, bundle, token, pipeline, index, _ = cortex
    base = index.ontology
    updated = tuple(
        shape.model_copy(update={"maximum": 3}) if shape.maximum == 2 else shape
        for shape in base.cardinalities
    )
    trial = base.model_copy(
        update={
            "definition": base.definition.model_copy(update={"version": base.namespace + "weaker"}),
            "cardinalities": updated,
        }
    )
    result = pipeline.assess_candidate(trial, write_token=token)
    assert result.outcome == "REJECTED"
    assert "protected_constraint" in {item.code for item in result.diagnostics}
    assert pipeline.ontology_fingerprint == index.fingerprint
    with pytest.raises(ProfileError, match="protected"):
        bundle.registry.register(bundle.manifest.domain_id, trial)


def test_candidate_checks_new_requirement_against_committed_corpus(cortex):
    _, bundle, token, pipeline, index, _ = cortex
    assert pipeline.ingest(bundle.records, write_token=token).outcome == "VALIDATED"
    before = pipeline.snapshot()
    base = index.ontology
    child = base.subclasses[0].child
    extra = Cardinality(
        class_id=child, predicate_id=base.namespace + "alternateLocation", minimum=1
    )
    trial = base.model_copy(
        update={
            "definition": base.definition.model_copy(
                update={"version": base.namespace + "candidate-required"}
            ),
            "cardinalities": (*base.cardinalities, extra),
        }
    )
    assessment = pipeline.assess_candidate(trial, write_token=token)
    assert assessment.outcome == "QUARANTINED"
    assert {item.code for item in assessment.diagnostics} == {"missing_required_property"}
    assert assessment.ontology_fingerprint != pipeline.ontology_fingerprint
    assert pipeline.snapshot() == before
