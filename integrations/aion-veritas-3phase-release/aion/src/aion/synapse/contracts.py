"""V4 rules, reasoning views and bounded explanations."""

from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, field_validator, model_validator

from aion.contracts.base import SHA256, Model, RecordId, SemanticId, Text, WireModel
from aion.contracts.knowledge import EntityReference, TypedLiteral
from aion.cortex.limits import check_size
from aion.mnemosyne.contracts import Cutoff, TemporalQuery

Constant = Annotated[EntityReference | TypedLiteral, Field(discriminator="kind")]
Support = Literal["SUPPORTED", "UNSUPPORTED", "NOT_EVALUATED", "EVALUATION_INCOMPLETE"]


class SynapseContract(WireModel):
    schema_version: Literal["4.0"]
    max_wire_bytes: ClassVar[int] = 4 * 1024 * 1024

    @classmethod
    def from_json(cls, data: str | bytes) -> Self:
        check_size(data, cls.max_wire_bytes)
        return super().from_json(data)


class Variable(Model):
    kind: Literal["variable"]
    name: RecordId


class VariableType(Model):
    name: RecordId
    type_id: SemanticId


Term = Annotated[Variable | TypedLiteral, Field(discriminator="kind")]


class Atom(Model):
    predicate_id: SemanticId
    subject: Variable
    object: Term


class Rule(Model):
    rule_id: RecordId
    version: RecordId
    provenance: Text
    variables: Annotated[tuple[VariableType, ...], Field(min_length=1, max_length=12)]
    body: Annotated[tuple[Atom, ...], Field(min_length=1, max_length=6)]
    head: Atom

    @field_validator("variables")
    @classmethod
    def variable_order(cls, items: tuple[VariableType, ...]) -> tuple[VariableType, ...]:
        return tuple(sorted(items, key=lambda item: item.name))

    @model_validator(mode="after")
    def range_restriction(self) -> Self:
        declared = {item.name for item in self.variables}
        body = {
            term.name
            for atom in self.body
            for term in (atom.subject, atom.object)
            if isinstance(term, Variable)
        }
        head = {
            term.name
            for term in (self.head.subject, self.head.object)
            if isinstance(term, Variable)
        }
        if not head <= body:
            raise ValueError("head variables must be bound by positive premises")
        if body != declared or len(declared) != len(self.variables):
            raise ValueError("declare exactly the variables appearing in positive premises")
        if len(set(self.body)) != len(self.body):
            raise ValueError("duplicate body atom")
        return self


class RuleSet(SynapseContract):
    max_wire_bytes: ClassVar[int] = 256 * 1024
    rule_set_id: RecordId
    version: RecordId
    domain_id: RecordId
    ontology_version: SemanticId
    ontology_fingerprint: SHA256
    rules: Annotated[tuple[Rule, ...], Field(max_length=128)]
    disabled_rule_ids: Annotated[tuple[RecordId, ...], Field(max_length=128)] = ()

    @field_validator("rules")
    @classmethod
    def rule_order(cls, items: tuple[Rule, ...]) -> tuple[Rule, ...]:
        return tuple(sorted(items, key=lambda item: item.rule_id))

    @field_validator("disabled_rule_ids")
    @classmethod
    def disabled_order(cls, items: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(items))

    @model_validator(mode="after")
    def unique_rules(self) -> Self:
        ids = {rule.rule_id for rule in self.rules}
        disabled = set(self.disabled_rule_ids)
        if (
            len(ids) != len(self.rules)
            or len(disabled) != len(self.disabled_rule_ids)
            or not disabled <= ids
        ):
            raise ValueError("rule IDs must be unique and disabled IDs must be declared")
        return self


class RulePin(Model):
    rule_set_id: RecordId
    version: RecordId
    fingerprint: SHA256


class Fact(Model):
    predicate_id: SemanticId
    subject_id: RecordId
    object: Constant


class ReasoningContext(Model):
    domain_id: RecordId
    ontology_version: SemanticId
    ontology_fingerprint: SHA256
    snapshot_fingerprint: SHA256
    through_sequence: Cutoff
    query: TemporalQuery
    rule_pin: RulePin
    trust: Literal["accepted_only", "accepted_and_reported"]
    reconstruction: Literal["pinned_rule_set"] = "pinned_rule_set"


class EvidenceOrigin(Model):
    evidence_id: RecordId
    source_id: RecordId
    source_record_id: RecordId
    revision: Text


class BaseAssertion(Model):
    premise_id: RecordId
    claim_id: RecordId
    admission_event_id: RecordId
    fact: Fact
    status: Literal["accepted", "reported"]
    applicability: Literal["definite", "possible", "knowledge_only"]
    evidence: tuple[EvidenceOrigin, ...]


class Premise(Model):
    kind: Literal["base", "conclusion"]
    reference_id: RecordId


class Binding(Model):
    name: RecordId
    value: Constant


class Derivation(Model):
    derivation_id: RecordId
    conclusion_id: RecordId
    rule_id: RecordId
    rule_version: RecordId
    rule_provenance: Text
    premises: tuple[Premise, ...]
    bindings: tuple[Binding, ...]
    direct_evidence_ids: tuple[RecordId, ...]
    cyclic_premise_ids: tuple[RecordId, ...] = ()
    grounding: Literal["rank_decreasing", "recursive_or_nonminimal"]
    qualification: Literal["policy_qualified", "accepted_definite_path"]
    status: Literal["SUPPORTED"] = "SUPPORTED"


class Conclusion(Model):
    conclusion_id: RecordId
    fact: Fact
    status: Literal["SUPPORTED", "UNSUPPORTED"]
    justification_ids: tuple[RecordId, ...]
    qualification: Literal["policy_qualified", "accepted_definite_path"] | None


class Invalidated(Model):
    at_sequence: Cutoff
    rule_pin: RulePin
    derivation_id: RecordId
    conclusion_id: RecordId
    unavailable_premise_ids: tuple[RecordId, ...]
    rule_unavailable: bool
    status: Literal["UNSUPPORTED"] = "UNSUPPORTED"


class ReasoningView(SynapseContract):
    state: Literal["COMPLETE", "EVALUATION_INCOMPLETE", "STALE"]
    context: ReasoningContext
    bases: tuple[BaseAssertion, ...] = ()
    conclusions: tuple[Conclusion, ...] = ()
    derivations: tuple[Derivation, ...] = ()
    invalidated: tuple[Invalidated, ...] = ()
    affected_conclusion_ids: tuple[RecordId, ...] = ()
    evaluated_components: int = 0
    reused_components: int = 0
    limitations: tuple[Text, ...] = ()

    @model_validator(mode="after")
    def no_partial_publication(self) -> Self:
        if self.state != "COMPLETE" and (
            self.bases
            or self.conclusions
            or self.derivations
            or self.invalidated
            or self.affected_conclusion_ids
        ):
            raise ValueError("an incomplete or stale view cannot present proof data")
        self._verify_grounded_proofs()
        return self

    def _verify_grounded_proofs(self) -> None:
        bases = {row.premise_id for row in self.bases}
        conclusions = {row.conclusion_id: row for row in self.conclusions}
        derivations = {row.derivation_id: row for row in self.derivations}
        if (len(bases), len(conclusions), len(derivations)) != (
            len(self.bases),
            len(self.conclusions),
            len(self.derivations),
        ):
            raise ValueError("duplicate proof identity")
        supported = {key for key, row in conclusions.items() if row.status == "SUPPORTED"}
        linked = set()
        for key, row in conclusions.items():
            if (key in supported) != bool(row.justification_ids):
                raise ValueError("supported conclusions require justifications")
            if len(row.justification_ids) != len(set(row.justification_ids)):
                raise ValueError("duplicate justification link")
            for derivation_id in row.justification_ids:
                proof = derivations.get(derivation_id)
                if proof is None or proof.conclusion_id != key:
                    raise ValueError("justification does not resolve to its conclusion")
                linked.add(derivation_id)
        if linked != derivations.keys():
            raise ValueError("unlinked derivation")
        watchers: dict[str, list[str]] = {}
        missing: dict[str, int] = {}
        agenda: list[str] = []
        reached: set[str] = set()
        for key, proof in derivations.items():
            dependencies = {ref.reference_id for ref in proof.premises if ref.kind == "conclusion"}
            if (
                not proof.premises
                or not dependencies <= supported
                or any(
                    ref.kind == "base" and ref.reference_id not in bases for ref in proof.premises
                )
            ):
                raise ValueError("derivation requires resolved premises")
            missing[key] = len(dependencies)
            if not dependencies:
                agenda.append(proof.conclusion_id)
            for dep in dependencies:
                watchers.setdefault(dep, []).append(key)
        while agenda:
            node = agenda.pop()
            if node in reached:
                continue
            reached.add(node)
            for key in watchers.get(node, ()):
                missing[key] -= 1
                if not missing[key]:
                    agenda.append(derivations[key].conclusion_id)
        if reached != supported:
            raise ValueError("unsupported cyclic proof graph")


class Explanation(SynapseContract):
    context: ReasoningContext
    conclusion_id: RecordId
    conclusion: Conclusion | None
    status: Support
    bases: tuple[BaseAssertion, ...] = ()
    derivations: tuple[Derivation, ...] = ()
    invalidated: tuple[Invalidated, ...] = ()
    source_ids: tuple[RecordId, ...] = ()
    evidence_origins: tuple[EvidenceOrigin, ...] = ()
    independence: Literal["unassessed"] = "unassessed"
    truncated: bool = False
    limitations: tuple[Text, ...] = ()
