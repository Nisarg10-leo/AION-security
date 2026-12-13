"""Approval and scope validation for immutable rule versions."""

from hashlib import sha256
from threading import Lock

from aion.contracts import canonical_json
from aion.cortex.contracts import CortexOntology
from aion.cortex.limits import check_size
from aion.cortex.registry import OntologyIndex, index_ontology

from .contracts import RulePin, RuleSet, Variable


class ReasoningError(ValueError):
    """The requested rule set or reconstruction context is incompatible."""


def _validate(program: RuleSet, index: OntologyIndex) -> None:
    if (program.ontology_version, program.ontology_fingerprint) != (
        index.ontology.definition.version,
        index.fingerprint,
    ):
        raise ReasoningError("rule set requires the exact ontology version and fingerprint")
    for rule in program.rules:
        types = {var.name: var.type_id for var in rule.variables}
        for atom in (*rule.body, rule.head):
            signature = index.predicates.get(atom.predicate_id)
            if signature is None:
                raise ReasoningError(f"undeclared predicate in rule {rule.rule_id}")
            if signature.domain not in index.ancestors.get(types[atom.subject.name], ()):
                raise ReasoningError(f"incompatible subject type in rule {rule.rule_id}")
            term = atom.object
            if signature.kind == "object":
                allowed = isinstance(term, Variable) and signature.range in index.ancestors.get(
                    types[term.name], ()
                )
            else:
                allowed = (
                    types[term.name] if isinstance(term, Variable) else term.datatype
                ) == signature.range
            if not allowed:
                raise ReasoningError(f"incompatible object type in rule {rule.rule_id}")


class RuleRegistry:
    """Trusted application composition. Only validated, approved pins are executable."""

    def __init__(self, *, approval_token: object) -> None:
        if approval_token is None:
            raise ReasoningError("an opaque rule approval capability is required")
        self._token = approval_token
        self._programs: dict[tuple[str, str], bytes] = {}
        self._rule_versions: dict[tuple[str, str, str, str], bytes] = {}
        self._lock = Lock()

    def _authorize(self, token: object) -> None:
        if token is not self._token:
            raise ReasoningError("unauthorized rule approval")

    def register(
        self, data: bytes | str, ontology: CortexOntology, *, approval_token: object
    ) -> RulePin:
        self._authorize(approval_token)
        program = RuleSet.from_json(data)
        _validate(program, index_ontology(ontology))
        raw = canonical_json(program)
        check_size(raw, RuleSet.max_wire_bytes)
        key = (program.rule_set_id, program.version)
        fingerprint = sha256(raw).hexdigest()
        versions = {
            (
                program.domain_id,
                program.ontology_fingerprint,
                rule.rule_id,
                rule.version,
            ): canonical_json(rule)
            for rule in program.rules
        }
        with self._lock:
            previous = self._programs.get(key)
            if previous is not None and previous != raw:
                raise ReasoningError("rule set version already identifies a different program")
            if any(
                k in self._rule_versions and self._rule_versions[k] != value
                for k, value in versions.items()
            ):
                raise ReasoningError("changed rule content requires a new rule version")
            if previous is None and len(self._programs) >= 64:
                raise ReasoningError("rule registry capacity exceeded")
            self._rule_versions.update(versions)
            self._programs[key] = raw
        return RulePin(rule_set_id=key[0], version=key[1], fingerprint=fingerprint)

    def resolve(self, pin: RulePin) -> RuleSet:
        with self._lock:
            raw = self._programs.get((pin.rule_set_id, pin.version))
        if raw is None or sha256(raw).hexdigest() != pin.fingerprint:
            raise ReasoningError("unavailable or mismatched approved rule pin")
        return RuleSet.from_json(raw)

    def deactivate(
        self,
        pin: RulePin,
        rule_ids: tuple[str, ...],
        new_version: str,
        ontology: CortexOntology,
        *,
        approval_token: object,
    ) -> RulePin:
        self._authorize(approval_token)
        program = self.resolve(pin)
        if not rule_ids or set(rule_ids) <= set(program.disabled_rule_ids):
            raise ReasoningError("deactivation requires an enabled rule")
        disabled = tuple(sorted({*program.disabled_rule_ids, *rule_ids}))
        updated = program.model_copy(update={"version": new_version, "disabled_rule_ids": disabled})
        return self.register(canonical_json(updated), ontology, approval_token=approval_token)
