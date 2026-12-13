"""Bounded presentation operations over the one frozen Core and supplied controllers."""

import json
import re
from functools import cached_property
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

from aion.contracts import canonical_json
from aion.domains.convergence.runtime import DashboardRequest, Runtime, State
from aion.domains.nexus import fixture as nexus
from aion.domains.nexus.demo import options, point
from aion.domains.nexus.vocabulary import checked_index
from aion.domains.sentinel.command import Request as SentinelRequest
from aion.domains.sentinel.command import run_request
from aion.domains.sentinel.workflow import run
from aion.domains.veritas import fixture as veritas
from aion.domains.veritas.contracts import Request as VeritasRequest
from aion.domains.veritas.prevent import GateRequest
from aion_context.adapters.dashboard_boundary import DashboardAdapterBoundary
from aion_context.adapters.veritas_boundary import (
    PreventGateAdapterBoundary,
    VeritasAdapterBoundary,
)
from aion_context.pipeline.resolver import ContextResolver
from aion_context.registry import TrustedRegistry
from aion_person5.controller import Person5Controller

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "aion"
FIXTURES = ROOT / "fixtures"
SENTINEL = FIXTURES / "sentinel"
ENGINE = "ad9f36ead7b3c015eaebc865a8ac4b081e86124b"
START = 4
VERITAS_OPS = {
    "assess_exposure",
    "assess_risk_decision",
    "explain_decision_change",
    "reconstruct_historical_assessment",
    "evaluate_defensive_options",
}
ACTION_OPERATIONS = {
    "findings": "list_vulnerability_findings",
    "combined": "list_combined_assessments",
    "proof": "inspect_supporting_proofs",
    "guardrails": "list_preventive_guardrails",
    "gate": "evaluate_proposed_change",
    "replay": "replay_evidence_event",
    "history": "reconstruct_historical_decision",
    "portfolio": "compare_defensive_options",
    "quarantine": "inspect_quarantine",
}
SAMPLE_QUESTION = (
    "Review risk decision synthetic:veritas:decision-checkout under policy veritas:scoped-decision:1"
    " and rule version 1 at valid_at 2026-02-15T12:00:00Z through sequence 3."
)


def load(path):
    return json.loads(path.read_bytes())


def elapsed(start):
    return (perf_counter_ns() - start) / 1e6


def error(code, message):
    return {"error": code, "message": message}


class LegacyBridge:
    """Person 4's three typed ports backed by Person 5's actual dispatch."""

    def __init__(self, scenario, cutoff, controller):
        self.state = State(scenario=scenario, sequence=cutoff)
        self.controller = controller
        self.core_ms = 0.0

    def send(self, op, **fields):
        request = DashboardRequest(
            schema_version="dashboard.1", op=op, state=self.state, **fields
        )
        start = perf_counter_ns()
        try:
            return self.controller.dispatch(request)
        finally:
            self.core_ms += elapsed(start)

    def check_scope(self, scope):
        if scope.valid_at != veritas.AT or scope.through_sequence > self.state.sequence:
            raise ValueError(
                "Analyst task is outside the visible D004-A cursor or valid instant."
            )

    def execute_veritas(self, wire):
        query = VeritasRequest.from_json(wire)
        self.check_scope(query.query.scope)
        if self.state.scenario != "veritas" or query.query.op not in VERITAS_OPS:
            raise ValueError(
                "Select the D004-A VERITAS scenario for analytical queries."
            )
        response = self.send("analytical", analytical=query)
        if response.analytical is None:
            raise ValueError(response.message or "VERITAS operation failed")
        return canonical_json(response.analytical)

    def execute_gate(self, payload):
        gate = GateRequest.from_json(json.dumps(payload))
        self.check_scope(gate.scope)
        if self.state.scenario != "prevent":
            raise ValueError("Select the D004-A PREVENT scenario for gate evaluation.")
        self.state = self.state.model_copy(
            update={"sequence": gate.scope.through_sequence}
        )
        response = self.send("evaluate_change", change_id=gate.change_id)
        if response.gate is None:
            raise ValueError(response.message or "PREVENT operation failed")
        return response.gate.model_dump(mode="json")

    def execute_dashboard(self, payload):
        query = DashboardRequest.from_json(json.dumps(payload))
        if query.op != "guardrails" or query.state.scenario != self.state.scenario:
            raise ValueError("Only scoped guardrail lookup is enabled for the analyst.")
        if query.state.sequence > self.state.sequence:
            raise ValueError("Guardrail lookup cutoff is beyond the selected cursor.")
        self.state = query.state
        return self.send("guardrails").model_dump(mode="json")


class SentinelPort:
    def __init__(self, runtime):
        self.runtime = runtime

    def operate(self, request):
        return run_request(self.runtime, canonical_json(request))


class Application:
    def __init__(self):
        self._legacy = {}
        self.manifest = load(SENTINEL / "scenario-manifest.json")
        self.indices = {
            int(key): value for key, value in self.manifest["commit_ids"].items()
        }

    @cached_property
    def runtime(self):
        root = CORE / "domains/cybersecurity/nexus"
        runtime = run(root, checked_index(root))
        if (
            runtime.event_ids != self.indices
            or sha256(runtime.session.store.export_log()).hexdigest()
            != self.manifest["event_log_file_sha256"]
        ):
            raise RuntimeError(
                "Built Core fixture differs from the frozen event registry."
            )
        return runtime

    @cached_property
    def sentinel(self):
        return Person5Controller(SentinelPort(self.runtime))

    def legacy(self, scenario):
        if scenario in self._legacy:
            return self._legacy[scenario]
        adapter = CORE / "domains/cybersecurity/veritas"
        runtime = Runtime(adapter, scenario)
        registry = TrustedRegistry.from_directory()
        context = runtime.frame(2).context
        if (registry.policy, registry.ontology_fingerprint, registry.rule_pin) != (
            context.policy,
            context.ontology_fingerprint,
            context.rule_pin.model_dump(mode="json"),
        ):
            raise ValueError("D004-A registry rule and ontology pins differ from Core.")
        self._legacy[scenario] = (runtime, registry)
        return runtime, registry

    def analyst(self, question, scenario, cutoff):
        if (
            scenario not in {"veritas", "prevent"}
            or not isinstance(question, str)
            or not 1 <= len(question) <= 2000
        ):
            return error(
                "INVALID_REQUEST", "Choose a D004-A scenario and a bounded question."
            )
        total = perf_counter_ns()
        runtime, registry = self.legacy(scenario)
        if type(cutoff) is not int or not 2 <= cutoff <= len(runtime.log.commits):
            return error("UNAVAILABLE_SCOPE", "D004-A cutoff is unavailable.")
        start = perf_counter_ns()
        transcript = ContextResolver(registry=registry).resolve(question)
        resolution_ms = elapsed(start)
        task = transcript.stage09_structured_request
        result = {
            "scenario": f"d004-a-{scenario}",
            "resolution_status": transcript.status.value,
            "reason": transcript.outcome_reason,
            "transcript": transcript.model_dump(mode="json"),
            "dispatch": None,
        }
        timings = {"resolution_ms": resolution_ms, "controller_ms": 0.0, "core_ms": 0.0}
        # A single-decision operation must not silently ignore an additional prose selector.
        selector_text = re.split(
            r"\b(?:policy|valid_at|valid time|cutoff|through sequence)\b",
            question,
            maxsplit=1,
            flags=re.IGNORECASE,
        )[0]
        if (
            task is not None
            and task.target_op == "assess_risk_decision"
            and re.search(
                r"\b(?:and|or|versus|vs)\b",
                selector_text,
                flags=re.IGNORECASE,
            )
        ):
            task = None
            result["resolution_status"] = "CLARIFICATION_REQUIRED"
            result["reason"] = "Select one decision for this single-decision operation."
        if task is not None:
            port = LegacyBridge(scenario, cutoff, Person5Controller(runtime))
            dispatch = {
                "veritas.1": VeritasAdapterBoundary(port),
                "prevent.1": PreventGateAdapterBoundary(port),
                "dashboard.1": DashboardAdapterBoundary(port),
            }.get(task.contract_version)
            start = perf_counter_ns()
            try:
                if dispatch is None:
                    raise ValueError("Unsupported analyst contract.")
                observed = dispatch.dispatch(task)
                result["dispatch"] = {
                    "status": observed.status,
                    "contract_version": observed.contract_version,
                    "operation": observed.target_op,
                    "request": observed.request_payload,
                    "response": observed.response_payload,
                }
            except (ValueError, KeyError, OSError) as exc:
                result["dispatch"] = error("DISPATCH_REJECTED", str(exc))
            timings["core_ms"] = port.core_ms
            timings["controller_ms"] = max(0.0, elapsed(start) - port.core_ms)
        timings["end_to_end_ms"] = elapsed(total)
        return {**result, "timings": timings}

    def repository_assessment(self, repository_url):
        from phase2.local_explainer import explain

        from . import graph
        from .repository_assessment import assess_repository

        def persist_or_fallback(knowledge_graph):
            try:
                return graph.persist_repository_assessment(knowledge_graph)
            except graph.ERRORS:
                return {
                    **knowledge_graph,
                    "backend": "Ontology-validated local graph (Neo4j standby)",
                    "counts": {
                        "nodes": len(knowledge_graph["nodes"]),
                        "edges": len(knowledge_graph["edges"]),
                    },
                }

        report = assess_repository(
            repository_url,
            persist_graph=persist_or_fallback,
            ontology_path=ROOT / "ontology/aion.ttl",
        )
        report["llm"] = explain(report)
        return report

    def local_llm_status(self):
        from phase2.local_explainer import status

        return status()

    def catalogue(self):
        return {
            "engine": ENGINE,
            "scenario": self.manifest["scenario"],
            "valid_at": self.manifest["valid_at"],
            "start": START,
            "cutoffs": self.manifest["cutoffs"],
            "events": self.indices,
            "changes": self.manifest["change_ids"],
            "options": self.manifest["option_ids"],
            "constraints": self.manifest["business_constraints"],
            "sample_question": SAMPLE_QUESTION,
        }

    def execute(self, action, cutoff, *, key=None, max_cost=None, max_minutes=None):
        if (
            action not in ACTION_OPERATIONS
            or type(cutoff) is not int
            or cutoff not in self.indices
        ):
            return error(
                "INVALID_REQUEST",
                "Operation or accepted cutoff is outside the catalogue.",
            )
        fields = {
            "op": ACTION_OPERATIONS[action],
            "scope": point(cutoff).model_dump(mode="json"),
        }
        if action == "gate":
            if key not in self.manifest["change_ids"]:
                return error("UNKNOWN_ID", "Change is outside the approved catalogue.")
            fields["change_id"] = key
        if action == "replay":
            if key is None or key != self.indices.get(cutoff + 1):
                return error(
                    "EVENT_MISMATCH", "Select the next accepted fixture transaction."
                )
            fields["commit_id"] = key
        if action == "history":
            fields["decision_id"] = key or "synthetic:veritas:decision-checkout"
        if action == "proof":
            if key not in {nexus.MAIN, nexus.NEW}:
                return error(
                    "UNKNOWN_ID",
                    "Assessment is outside the declared two-finding fixtures.",
                )
            fields["combined_id"] = key
        if action == "portfolio":
            supplied = options().model_dump(mode="json")
            for name, value in (
                ("max_cost_units", max_cost),
                ("max_downtime_minutes", max_minutes),
            ):
                if value is not None:
                    if type(value) is not int or not 0 <= value <= 1000000:
                        return error(
                            "INVALID_REQUEST",
                            "Use non-negative bounded whole-unit constraints.",
                        )
                    supplied[name] = value
            fields["options"] = supplied
        try:
            request = SentinelRequest.from_json(
                json.dumps({"schema_version": "sentinel.1", "query": fields})
            )
            controller = self.sentinel
            start = perf_counter_ns()
            response = controller.dispatch(request)
            core_ms = elapsed(start)
            return {
                "mode": "LIVE_CORE",
                "request": request.model_dump(mode="json"),
                "response": response.model_dump(mode="json"),
                "core_and_dispatch_ms": core_ms,
            }
        except (ValueError, OSError, RuntimeError, KeyError) as exc:
            return error("ENGINE_UNAVAILABLE", str(exc))

    def admissions(self, cutoff):
        if type(cutoff) is not int or cutoff not in self.indices:
            return error("UNAVAILABLE_SCOPE", "Unknown cutoff.")
        rows = [
            row.model_dump(mode="json")
            for row in self.runtime.queue
            if row.input_sequence <= cutoff
            and (row.receipt is None or row.receipt.commit_sequence <= cutoff)
        ]
        return {
            "mode": "LIVE_CORE_FIXTURE",
            "cutoff": cutoff,
            "audit": rows,
            "live_model": False,
        }
