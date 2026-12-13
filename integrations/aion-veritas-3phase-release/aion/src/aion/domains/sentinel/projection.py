"""Scope-keyed, rebuildable Neo4j export based on actual Core results."""

from hashlib import sha256
from typing import Literal, Self

from pydantic import model_validator

from aion.contracts.base import SHA256, Model, RecordId, Text, WireModel
from aion.domains.cybersecurity.domain import term
from aion.domains.nexus.demo import point
from aion.domains.nexus.engine import combined
from aion.domains.veritas.contracts import Context
from aion.synapse.proof import explain

from .command import GuardrailRecord
from .workflow import Runtime

SCENARIO = "sentinel-synthetic-checkout-v1"
Kind = Literal[
    "CombinedAssessment",
    "Finding",
    "Deployment",
    "BusinessAsset",
    "Decision",
    "Condition",
    "JointRequirement",
    "Witness",
    "Conclusion",
    "Derivation",
    "Premise",
    "Evidence",
    "Guardrail",
    "ReviewedAdmission",
]


class Node(Model):
    key: RecordId
    kind: Kind
    record_id: RecordId
    state: Text | None = None
    configuration: Text | None = None
    catalog_change_id: RecordId | None = None


class Edge(Model):
    source: RecordId
    target: RecordId
    relation: RecordId


class Projection(WireModel):
    schema_version: Literal["sentinel.projection.1"] = "sentinel.projection.1"
    scenario: RecordId = SCENARIO
    cutoff_label: RecordId
    scope_key: SHA256
    context: Context
    ledger_snapshot_fingerprint: SHA256
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]

    @model_validator(mode="after")
    def scoped_references(self) -> Self:
        keys = {node.key for node in self.nodes}
        if len(keys) != len(self.nodes):
            raise ValueError("duplicate projection node")
        if any(not key.startswith(self.scope_key + ":") for key in keys):
            raise ValueError("projection node is outside the selected scope")
        if len(set(self.edges)) != len(self.edges) or any(
            edge.source not in keys or edge.target not in keys for edge in self.edges
        ):
            raise ValueError("projection edge is duplicate or has an invalid endpoint")
        return self


def export_projection(
    runtime: Runtime, cutoff_label: str, guardrails: tuple[GuardrailRecord, ...]
) -> Projection:
    session = runtime.session
    scope = point(runtime.cutoffs[cutoff_label])
    frame = session.frame(scope)
    raw = session.original(scope)
    scope_key = sha256(
        "\n".join(
            (
                SCENARIO,
                frame.context.ontology_version,
                scope.valid_at.isoformat(),
                str(scope.through_sequence),
                raw.knowledge.fingerprint,
                frame.context.snapshot_fingerprint,
            )
        ).encode()
    ).hexdigest()
    nodes: dict[str, Node] = {}
    edges: set[Edge] = set()

    def node(
        kind: Kind,
        identifier: str,
        state: str | None = None,
        *,
        configuration: str | None = None,
        catalog_change_id: str | None = None,
    ) -> str:
        key = f"{scope_key}:{kind}:{sha256(identifier.encode()).hexdigest()}"
        previous = nodes.get(key)
        if previous is not None and state is None:
            return key
        if previous is not None and previous.state not in (None, state):
            raise ValueError("projection identity has inconsistent states")
        nodes[key] = Node(
            key=key,
            kind=kind,
            record_id=identifier,
            state=state,
            configuration=configuration,
            catalog_change_id=catalog_change_id,
        )
        return key

    def link(source: str, target: str, name: str) -> None:
        edges.add(Edge(source=source, target=target, relation=name))

    eligible_claims = {row.claim_id for row in frame.view.bases}
    for entry in runtime.queue:
        receipt = entry.receipt
        if (
            receipt is None
            or entry.candidate is None
            or receipt.commit_sequence > scope.through_sequence
        ):
            continue
        active = receipt.disposition_claim_id in eligible_claims
        admitted = node(
            "ReviewedAdmission", receipt.review_id, "ELIGIBLE" if active else "INELIGIBLE"
        )
        link(
            admitted,
            node("Evidence", entry.candidate.proposal.passage.evidence_id),
            "reviewedSource",
        )
        if active:
            link(admitted, node("Witness", receipt.witness_id), "admittedWitness")

    for identifier in raw.visible("CombinedExposureAssessment"):
        current = combined(session, frame, identifier, raw)
        record = node(
            "CombinedAssessment", identifier, current.status, configuration=current.configuration
        )
        for requirement in raw.joints.get(identifier, ()):
            requirement_key = node("JointRequirement", requirement)
            link(record, requirement_key, "declaredRequirement")
            condition_id = raw.facts.target(requirement, "jointCondition")
            link(requirement_key, node("Condition", condition_id), "jointCondition")
        link(record, node("Deployment", current.deployment_id), "combinedDeployment")
        link(record, node("BusinessAsset", current.asset_id), "combinedAsset")
        for name, finding in zip(
            ("combinedFirst", "combinedSecond"), current.findings, strict=True
        ):
            link(record, node("Finding", finding.assessment_id, finding.status), name)
        for review in current.condition_reviews:
            link(
                record, node("Condition", review.condition_id, review.status), "evaluatedCondition"
            )
        for impact in current.dependent_decisions:
            link(
                record,
                node("Decision", impact.decision_id, impact.current_decision_status),
                "combinedAffectsDecision",
            )
        for joint in current.joint_proofs:
            requirement = node("JointRequirement", joint.requirement_id, "SUPPORTED")
            link(record, requirement, "combinedSupportedBy")
            link(requirement, node("Condition", joint.condition_id), "jointCondition")
            for witness in joint.witness_ids:
                witness_key = node("Witness", witness, "SUPPORTED")
                link(requirement, witness_key, "jointHasWitness")
                for cite in frame.citations(raw.rows(witness)):
                    link(witness_key, node("Evidence", cite.evidence_id), "attributedSource")
        for result in frame.view.conclusions:
            if (
                result.status != "SUPPORTED"
                or result.fact.subject_id != identifier
                or result.fact.predicate_id != term("combinedSupportedBy")
            ):
                continue
            graph = explain(frame.view, result.conclusion_id, max_nodes=384)
            if graph.truncated:
                raise ValueError("projection would omit supporting proof dependencies")
            link(
                record, node("Conclusion", result.conclusion_id, "SUPPORTED"), "combinedConclusion"
            )
            for step in graph.derivations:
                proof = node("Derivation", step.derivation_id, step.rule_id)
                link(node("Conclusion", step.conclusion_id, "SUPPORTED"), proof, "justifiedBy")
                for premise in step.premises:
                    if premise.kind == "base":
                        link(proof, node("Premise", premise.reference_id), "requiresPremise")
                    else:
                        link(
                            proof,
                            node("Conclusion", premise.reference_id, "SUPPORTED"),
                            "requiresConclusion",
                        )
            for base in graph.bases:
                premise_key = node("Premise", base.premise_id)
                for origin in base.evidence:
                    link(premise_key, node("Evidence", origin.evidence_id), "evidencedBy")
        for item in guardrails:
            guard = item.guardrail
            if guard.before.context.scope != scope or guard.combined_id != identifier:
                continue
            state = node(
                "Guardrail", guard.guardrail_id, guard.status, catalog_change_id=guard.change_id
            )
            link(state, record, "appliesToComposition")
            link(state, node("BusinessAsset", guard.asset_id), "protectsAsset")
            for impact in guard.before.dependent_decisions:
                link(state, node("Decision", impact.decision_id), "affectsDecision")
            for proof_id in guard.before.proof_ids:
                proof = node("Derivation", proof_id)
                if nodes[proof].state is None:
                    raise ValueError("guardrail accepted proof is absent from the exported graph")
                link(state, proof, "reliesOnAcceptedProof")
    return Projection(
        cutoff_label=cutoff_label,
        scope_key=scope_key,
        context=frame.context,
        ledger_snapshot_fingerprint=raw.knowledge.fingerprint,
        nodes=tuple(nodes[key] for key in sorted(nodes)),
        edges=tuple(sorted(edges, key=lambda item: (item.source, item.relation, item.target))),
    )
