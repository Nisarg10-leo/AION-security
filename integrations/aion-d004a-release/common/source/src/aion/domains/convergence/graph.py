"""Materialize one verified fixture cutoff into a scoped Neo4j CSV projection."""

import csv
import json
import re
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

from aion.contracts import canonical_json
from aion.contracts.base import Model
from aion.contracts.knowledge import TypedLiteral
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity.domain import NS
from aion.domains.veritas.contracts import Context
from aion.domains.veritas.engine import change_report
from aion.domains.veritas.evaluation import full
from aion.mnemosyne.contracts import RecordClaim

from .runtime import BASELINE, DashboardRequest, Runtime, Scenario, State

META = (
    "AionScope",
    "AionAssertion",
    "AionEvidence",
    "AionCommit",
    "AionEvent",
    "AionConclusion",
    "AionDerivation",
    "AionDecision",
    "AionAssessment",
    "AionDecisionChange",
    "AionGuardrail",
    "AionGate",
)


def vocabulary(index: OntologyIndex) -> dict[str, object]:
    return {
        "namespace": index.ontology.namespace,
        "version": index.ontology.definition.version,
        "fingerprint": index.fingerprint,
        "classes": {
            row.type_id: "Rdf" + row.type_id.removeprefix(NS)
            for row in index.ontology.definition.entity_types
        },
        "predicates": {
            prop.predicate_id: {
                "domain": prop.domain,
                "range": prop.range,
                "anchor": "AionAssertion",
                "relationship_type": "AION_EDGE" if prop.kind == "object" else None,
                "predicate_key": prop.predicate_id.removeprefix(NS),
                "literal_columns": ["datatype", "value"] if prop.kind == "datatype" else [],
            }
            for prop in index.ontology.definition.predicates
        },
        "cardinalities": [row.model_dump(mode="json") for row in index.ontology.cardinalities],
    }


@dataclass
class Projection:
    scope: str
    context: Context
    scenario: Scenario
    nodes: dict[str, dict[str, str]] = field(default_factory=dict)
    edges: dict[str, dict[str, str]] = field(default_factory=dict)

    def node(self, label: str, key: str, body: Model, **properties: str) -> str:
        identifier = f"{label}:{key}"
        self.nodes[identifier] = {
            "scope": self.scope,
            "key": identifier,
            "label": label,
            "id": key,
            "status": "",
            "datatype": "",
            "value": "",
            "predicate": "",
            "sequence": "",
            "json": canonical_json(body).decode(),
            **properties,
        }
        return identifier

    def edge(self, start: str | None, predicate: str, end: str | None, via: str = "") -> None:
        if start is None or end is None:
            return
        key = sha256(
            json.dumps((start, predicate, end, via), separators=(",", ":")).encode()
        ).hexdigest()
        self.edges[key] = {
            "scope": self.scope,
            "key": key,
            "from_key": start,
            "to_key": end,
            "predicate": predicate,
            "assertion_id": via,
        }

    def write(self, out: Path, index: OntologyIndex) -> None:
        out.mkdir(parents=True, exist_ok=True)
        for name, rows in (("nodes", self.nodes), ("edges", self.edges)):
            iterator = iter(rows.values())
            first = next(iterator)
            with (out / f"{name}.csv").open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=tuple(first), lineterminator="\n")
                writer.writeheader()
                writer.writerow(first)
                writer.writerows(iterator)
        mapping = vocabulary(index)
        (out / "ontology-map.json").write_text(json.dumps(mapping, sort_keys=True, indent=2) + "\n")
        (out / "load.cypher").write_text(loader(index))
        (out / "scope.txt").write_text(self.scope + "\n")
        meta = {
            "scope": self.scope,
            "source_commit": BASELINE,
            "scenario": self.scenario,
            "context": self.context.model_dump(mode="json"),
            "nodes": len(self.nodes),
            "edges": len(self.edges),
        }
        (out / "scope-manifest.json").write_text(json.dumps(meta, sort_keys=True, indent=2) + "\n")


def loader(index: OntologyIndex) -> str:
    labels = (
        *META,
        *("Rdf" + row.type_id.removeprefix(NS) for row in index.ontology.definition.entity_types),
    )
    if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", item) for item in labels):
        raise ValueError("projection label is outside the reviewed identifier profile")
    commands = [
        "CREATE CONSTRAINT aion_node_key IF NOT EXISTS FOR (n:AionNode) REQUIRE (n.scope, n.node_key) IS UNIQUE;",
        "CREATE INDEX aion_label_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope, n.kind, n.id);",
        "CREATE INDEX aion_status_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope, n.kind, n.status);",
        """LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row
MERGE (n:AionNode {scope: row.scope, node_key: row.key})
SET n.kind = row.label, n.id = row.id, n.status = row.status, n.datatype = row.datatype,
    n.value = row.value, n.predicate = row.predicate, n.sequence = toInteger(row.sequence),
    n.detail_json = row.json;""",
    ]
    commands.extend(
        "LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row\n"
        f"WHERE row.label = '{label}'\n"
        "MATCH (n:AionNode {scope: row.scope, node_key: row.key})\n"
        f"SET n:{label};"
        for label in labels
    )
    commands.append("""LOAD CSV WITH HEADERS FROM 'file:///edges.csv' AS row
MATCH (left:AionNode {scope: row.scope, node_key: row.from_key})
MATCH (right:AionNode {scope: row.scope, node_key: row.to_key})
MERGE (left)-[e:AION_EDGE {edge_key: row.key}]->(right)
SET e.scope = row.scope, e.predicate = row.predicate, e.assertion_id = row.assertion_id;""")
    return "\n\n".join(commands) + "\n"


def create(runtime: Runtime, sequence: int) -> Projection:
    frame = runtime.frame(sequence)
    scope = frame.context.scope
    view = frame.view
    snap = runtime.store.query(view.context.query.model_copy(update={"through_sequence": sequence}))
    identity = "\n".join((runtime.scenario, str(sequence), snap.fingerprint))
    graph = Projection(sha256(identity.encode()).hexdigest(), frame.context, runtime.scenario)
    graph.node("AionScope", graph.scope, frame.context, sequence=str(sequence))
    entities = {
        row.entity.record.entity_id: graph.node(
            "Rdf" + row.entity.record.type_id.removeprefix(NS),
            row.entity.record.entity_id,
            row,
        )
        for row in snap.entities
    }
    evidences = {
        row.evidence.record.evidence_id: graph.node(
            "AionEvidence", row.evidence.record.evidence_id, row
        )
        for row in snap.evidence
    }
    assertions = {}
    commit_events = runtime.log.commits[:sequence]
    for commit in commit_events:
        for event in commit.events:
            operation = event.operation
            if isinstance(operation, RecordClaim):
                item = operation.claim.observation.record
                assertions[item.claim_id] = graph.node(
                    "AionAssertion",
                    item.claim_id,
                    item,
                    sequence=str(commit.sequence),
                    predicate=item.predicate_id,
                    status="not_visible_in_scope",
                )
                archive = assertions[item.claim_id]
                graph.edge(archive, "SUBJECT", entities.get(item.subject_id))
                if isinstance(item.object, TypedLiteral):
                    graph.nodes[archive].update(
                        datatype=item.object.datatype, value=item.object.value
                    )
                else:
                    graph.edge(archive, "OBJECT", entities.get(item.object.entity_id))
                for eid in item.evidence_ids:
                    graph.edge(archive, "CITES", evidences.get(eid))
    for row in snap.claims:
        item = row.claim.observation.record
        key = assertions[item.claim_id]
        columns = graph.nodes[key]
        columns.update(status=row.epistemic_status, json=canonical_json(row).decode())
        obj = item.object
        graph.edge(key, "SUBJECT", entities.get(item.subject_id))
        if isinstance(obj, TypedLiteral):
            columns.update(datatype=obj.datatype, value=obj.value)
        else:
            graph.edge(key, "OBJECT", entities.get(obj.entity_id))
            if row.epistemic_status in {"accepted", "reported"}:
                graph.edge(
                    entities.get(item.subject_id),
                    item.predicate_id.removeprefix(NS),
                    entities.get(obj.entity_id),
                    item.claim_id,
                )
        for source in item.evidence_ids:
            graph.edge(key, "CITES", evidences.get(source))

    identity_by_record = {**entities, **assertions, **evidences}
    events: dict[str, str] = {}
    for commit in commit_events:
        c = graph.node("AionCommit", commit.request_id, commit, sequence=str(commit.sequence))
        for event_row in commit.events:
            event_key = graph.node(
                "AionEvent",
                event_row.event_id,
                event_row,
                sequence=str(commit.sequence),
                status=event_row.operation.type,
            )
            events[event_row.event_id] = event_key
            graph.edge(c, "CONTAINS_EVENT", event_key)
            for item_id in event_row.affected_ids:
                graph.edge(event_key, "AFFECTS", identity_by_record.get(item_id))
            for evidence_id in event_row.evidence_ids:
                graph.edge(event_key, "ATTRIBUTED_TO", evidences.get(evidence_id))
    conclusions = {
        item.conclusion_id: graph.node(
            "AionConclusion",
            item.conclusion_id,
            item,
            status=item.status,
            predicate=item.fact.predicate_id,
        )
        for item in view.conclusions
    }
    derivations = {
        item.derivation_id: graph.node("AionDerivation", item.derivation_id, item)
        for item in view.derivations
    }
    bases = {row.premise_id: assertions.get(row.claim_id) for row in view.bases}
    for proof in view.derivations:
        node = derivations[proof.derivation_id]
        graph.edge(node, "SUPPORTS", conclusions.get(proof.conclusion_id))
        for premise in proof.premises:
            target = (
                bases.get(premise.reference_id)
                if premise.kind == "base"
                else conclusions.get(premise.reference_id)
            )
            graph.edge(node, "PREMISE", target)

    now = full(frame)
    decisions = {}
    for decision_record in now.values():
        decision = graph.node(
            "AionDecision",
            decision_record.decision_id,
            decision_record,
            status=decision_record.status,
        )
        decisions[decision_record.decision_id] = decision
        exposure = decision_record.exposure
        assessment = graph.node(
            "AionAssessment", exposure.assessment_id, exposure, status=exposure.status
        )
        graph.edge(decision, "ASSESSES", assessment)
        for required in decision_record.assumptions:
            graph.edge(decision, "REQUIRES_INVARIANT", entities.get(required.assumption_id))
        graph.edge(decision, "RECORD", entities.get(decision_record.decision_id))
        graph.edge(assessment, "AFFECTS_ASSET", entities.get(exposure.business_asset_id))
        graph.edge(assessment, "MODELED_DEPLOYMENT", entities.get(exposure.deployment_id))
        for ref in decision_record.citations:
            graph.edge(decision, "JUSTIFIED_BY", assertions.get(ref.claim_id))
        for derivation in exposure.proof_ids:
            graph.edge(assessment, "GROUNDED_BY", derivations.get(derivation))
    if sequence > 2:
        previous = runtime.frame(sequence - 1)
        changes = change_report(runtime.session, previous.context.scope, scope, full(previous), now)
        for change in changes:
            record = graph.node(
                "AionDecisionChange", change.decision_id, change, status=change.current_state
            )
            graph.edge(record, "CHANGES_DECISION", decisions.get(change.decision_id))
            for event_id in change.event_ids:
                graph.edge(events.get(event_id), "REASSESSED", record)

    guards = runtime.operate(
        DashboardRequest(
            schema_version="dashboard.1",
            op="guardrails",
            state=State(scenario=runtime.scenario, sequence=sequence),
        )
    )
    revisions: dict[str, str] = {}
    for guard in guards.guardrail_history:
        node = graph.node(
            "AionGuardrail",
            guard.revision_fingerprint,
            guard,
            status=guard.status,
            sequence=str(guard.context.scope.through_sequence),
        )
        graph.edge(node, "PROTECTS_ASSET", entities.get(guard.asset_id))
        graph.edge(node, "DEPENDS_ON_INVARIANT", entities.get(guard.invariant_id))
        graph.edge(node, "AFFECTS_DECISION", decisions.get(guard.decision_id))
        for citation in guard.evidence:
            graph.edge(node, "GUARDRAIL_EVIDENCE", evidences.get(citation.evidence_id))
        graph.edge(node, "PREVIOUS_GUARDRAIL_REVISION", revisions.get(guard.guardrail_id))
        revisions[guard.guardrail_id] = node
    for result in guards.gates:
        node = graph.node("AionGate", result.change_id, result, status=result.status)
        for item_id in result.affected_decisions:
            graph.edge(node, "EVALUATED_DECISION", decisions.get(item_id))
    if any(
        edge["from_key"] not in graph.nodes or edge["to_key"] not in graph.nodes
        for edge in graph.edges.values()
    ):
        raise ValueError("projection has a dangling edge")
    return graph
