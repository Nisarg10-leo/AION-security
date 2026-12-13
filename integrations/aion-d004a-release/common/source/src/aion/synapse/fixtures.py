"""Neutral reasoning fixtures built from the library and garden temporal scenarios."""

from dataclasses import dataclass
from pathlib import Path

from aion.contracts import canonical_json
from aion.contracts.ontology import ObjectPredicate
from aion.cortex.contracts import CortexOntology
from aion.cortex.registry import index_ontology
from aion.mnemosyne.contracts import (
    Operation,
    RecordClaim,
    RegisterOntology,
    RetractClaim,
    TemporalQuery,
    TemporalTransaction,
)
from aion.mnemosyne.fixtures import AT, Scenario, ScenarioClock, read_scenario, record
from aion.mnemosyne.store import TemporalStore

from .contracts import Atom, Rule, RuleSet, Variable, VariableType
from .registry import RuleRegistry


@dataclass(frozen=True, slots=True)
class Fixture:
    scenario: Scenario
    ontology: CortexOntology
    program: RuleSet
    original: TemporalTransaction
    initial: TemporalTransaction
    correction: TemporalTransaction
    remove_flag: TemporalTransaction
    remove_backup: TemporalTransaction
    restore: TemporalTransaction
    target_id: str
    backup_id: str

    @property
    def version(self) -> str:
        return self.ontology.definition.version

    @property
    def prefix(self) -> str:
        return self.ontology.namespace

    def query(self, sequence: int | None = None) -> TemporalQuery:
        return TemporalQuery(
            schema_version="3.0",
            ontology_version=self.version,
            through_sequence=sequence,
            valid_at=AT,
        )

    def history(self, *, alternatives: bool = True) -> tuple[TemporalStore, object, ScenarioClock]:
        store, token, clock = self.scenario.store()
        record(store, token, self.initial if alternatives else self.original)
        return store, token, clock

    def approval(self) -> tuple[RuleRegistry, object]:
        token = object()
        return RuleRegistry(approval_token=token), token


def build_fixture(path: Path) -> Fixture:
    seed = read_scenario(path)
    namespace = seed.ontology.namespace
    first, alternate, flag = (entry.record for entry in seed.batch.claims)
    declarations = {item.predicate_id: item for item in seed.ontology.definition.predicates}
    link = declarations[first.predicate_id]
    tag = declarations[flag.predicate_id]
    if not isinstance(link, ObjectPredicate) or tag.kind != "datatype":
        raise ValueError("synthetic fixture requires an object route and a literal condition")

    def relation(name: str) -> str:
        return namespace + name

    additions = tuple(
        ObjectPredicate(
            kind="object", predicate_id=relation(name), domain=link.domain, range=link.range
        )
        for name in ("backup", "decision", "followup", "isolatedInput", "isolatedOutput")
    )
    version = relation("synapse-v1")
    definition = seed.ontology.definition.model_copy(
        update={
            "version": version,
            "predicates": (*seed.ontology.definition.predicates, *additions),
        }
    )
    ontology = seed.ontology.model_copy(update={"definition": definition})
    index = index_ontology(ontology)
    x, y, z = (Variable(kind="variable", name=letter) for letter in ("x", "y", "z"))
    xy = (VariableType(name="x", type_id=link.domain), VariableType(name="y", type_id=link.range))

    def atom(predicate: str) -> Atom:
        return Atom(predicate_id=predicate, subject=x, object=y)

    def rule(key: str, sources: tuple[Atom, ...], dest: str, *, with_flag: bool = False) -> Rule:
        variables = (*xy, VariableType(name="z", type_id=tag.range)) if with_flag else xy
        return Rule(
            rule_id=key,
            version="1",
            provenance="synthetic controlled rule; fixture policy",
            variables=variables,
            body=sources,
            head=atom(relation(dest)),
        )

    program = RuleSet(
        schema_version="4.0",
        domain_id=seed.domain,
        ontology_version=version,
        ontology_fingerprint=index.fingerprint,
        rule_set_id=f"{seed.domain}:reasoning",
        version="1",
        rules=(
            rule(
                "primary",
                (atom(link.predicate_id), Atom(predicate_id=tag.predicate_id, subject=x, object=z)),
                "decision",
                with_flag=True,
            ),
            rule("backup-path", (atom(relation("backup")),), "decision"),
            rule("cascade", (atom(relation("decision")),), "followup"),
            rule("cycle", (atom(relation("followup")),), "decision"),
            rule("self", (atom(relation("followup")),), "followup"),
            rule("isolated", (atom(relation("isolatedInput")),), "isolatedOutput"),
        ),
    )

    def move(op: Operation) -> Operation:
        if isinstance(op, RegisterOntology):
            return op.model_copy(update={"ontology": ontology})
        if isinstance(op, RecordClaim):
            temporal = op.claim
            observation = temporal.observation
            return op.model_copy(
                update={
                    "ontology_version": version,
                    "claim": temporal.model_copy(
                        update={
                            "observation": observation.model_copy(
                                update={
                                    "record": observation.record.model_copy(
                                        update={"ontology_version": version}
                                    )
                                }
                            ),
                        }
                    ),
                }
            )
        return op.model_copy(update={"ontology_version": version})

    base = tuple(move(op) for op in seed.initial.operations)
    independent = next(
        op
        for op in base
        if isinstance(op, RecordClaim)
        and op.claim.observation.record.claim_id == alternate.claim_id
    )
    assert isinstance(independent, RecordClaim)

    def observed(name: str, kind: str) -> RecordClaim:
        c = independent.claim.observation
        return independent.model_copy(
            update={
                "claim": independent.claim.model_copy(
                    update={
                        "observation": c.model_copy(
                            update={
                                "record": c.record.model_copy(
                                    update={
                                        "claim_id": f"{seed.domain}:{name}",
                                        "predicate_id": relation(kind),
                                        "object": first.object,
                                        "contradiction_ids": (),
                                    }
                                )
                            }
                        ),
                    }
                )
            }
        )

    backup = observed("backup-assertion", "backup")
    isolated = observed("isolated-assertion", "isolatedInput")
    replacement = observed("restored-assertion", "backup")
    backup_id = backup.claim.observation.record.claim_id

    def remove(key: str) -> RetractClaim:
        return RetractClaim(
            type="claim_retracted",
            ontology_version=version,
            claim_id=key,
            reason="controlled withdrawal",
        )

    return Fixture(
        seed,
        ontology,
        program,
        seed.transaction("reasoning-original", *base),
        seed.transaction("reasoning-initial", *base, backup, isolated),
        seed.transaction("reasoning-correction", *(move(op) for op in seed.correction.operations)),
        seed.transaction("reasoning-remove-flag", remove(flag.claim_id)),
        seed.transaction("reasoning-remove-backup", remove(backup_id)),
        seed.transaction("reasoning-restoration", replacement),
        first.claim_id,
        backup_id,
    )


def bundle_bytes(fixture: Fixture) -> bytes:
    return canonical_json(fixture.program)
