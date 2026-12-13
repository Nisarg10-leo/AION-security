"""Execute the product demonstration over the actual application HTTP transport."""

import json
import sys
from pathlib import Path
from urllib.request import Request, urlopen

URL = "http://127.0.0.1:8765"
CHANGE = "synthetic:veritas:nexus-simulate-removing-shared-review"
SECOND = "synthetic:veritas:nexus-combined-unapproved"


def http(path, body=None):
    wire = None if body is None else json.dumps(body).encode()
    req = Request(URL + path, wire, {"Content-Type": "application/json"})
    with urlopen(req, timeout=150) as response:
        return json.load(response)


def main(path):
    catalog = http("/api/catalogue")
    cases = {}
    clocks = {}

    def run(name, action, cutoff, **extras):
        response = http("/api/run", {"action": action, "cutoff": cutoff, **extras})
        cases[name] = response
        if "core_and_dispatch_ms" in response:
            clocks[name] = {"core_and_dispatch_ms": response["core_and_dispatch_ms"]}
        if "graph_ms" in response:
            clocks[name] = {k: response[k] for k in ("graph_ms", "end_to_end_ms")}
        if "timings" in response:
            clocks[name] = response["timings"]
        print(name, flush=True)
        return response.get("response", response)

    initial = run("initial", "combined", 4)
    admitted = run("reviewed", "admissions", 6)
    assert (
        sum(
            row["status"] == "ADMITTED_UNDER_POLICY" and row["receipt"] is not None
            for row in admitted["audit"]
        )
        == 1
    )
    quarantine = run("quarantine", "quarantine", 6)
    assert len(quarantine["quarantine"]) and all(
        row["receipt"] is None for row in quarantine["quarantine"]
    )

    replay = run("admitted-event", "replay", 5, key=catalog["events"]["6"])
    assert replay["replay"]["to_scope"]["through_sequence"] == 6
    combined = run("combined", "combined", 6)
    second = next(
        a for a in combined["combined_assessments"] if a["combined_id"] == SECOND
    )
    assert second["status"] == "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE"
    assert len(second["findings"]) == 2 and len(second["proof_ids"]) == 13
    proof = run("proof", "proof", 6, key=SECOND)
    assert proof["proofs"] and proof["proofs"][0]["status"] == "SUPPORTED"

    blocked = run("blocked", "gate", 4, key=CHANGE)
    assert blocked["gate"]["status"] == "BLOCK_UNDER_MODELED_POLICY"
    assert blocked["gate"]["guardrail"]["status"] == "ACTIVE"
    assert (
        run("pass", "gate", 14, key=CHANGE)["gate"]["status"]
        == "PASS_UNDER_MODELED_POLICY"
    )
    assert (
        run("standby-replay", "replay", 13, key=catalog["events"]["14"])["replay"][
            "to_scope"
        ]["through_sequence"]
        == 14
    )
    assert (
        run("standby-withdrawal", "replay", 14, key=catalog["events"]["15"])["replay"][
            "to_scope"
        ]["through_sequence"]
        == 15
    )
    assert (
        run("withdrawal-block", "gate", 15, key=CHANGE)["gate"]["status"]
        == "BLOCK_UNDER_MODELED_POLICY"
    )
    lifecycle = run("guardrail-lifecycle", "guardrails", 15)
    selected = {
        row["guardrail"]["before"]["context"]["scope"]["through_sequence"]: row[
            "guardrail"
        ]["status"]
        for row in lifecycle["guardrails"]
        if row["guardrail"]["change_id"] == CHANGE
    }
    assert tuple(selected[seq] for seq in (4, 10, 14, 15)) == (
        "ACTIVE",
        "HELD_FOR_REVIEW",
        "RETIRED",
        "ACTIVE",
    )
    assert (
        run("source-withdrawal", "replay", 6, key=catalog["events"]["7"])["replay"][
            "to_scope"
        ]["through_sequence"]
        == 7
    )
    assert not run("withdrawn-proof", "proof", 7, key=SECOND)["proofs"]
    assert proof == run("historical-proof", "proof", 6, key=SECOND)

    winner = run("portfolio", "portfolio", 16)["optimization"]["recommended"]
    assert (winner["cost_units"], winner["downtime_minutes"]) == (250, 25)
    limited = run("tight-portfolio", "portfolio", 16, max_cost=100, max_minutes=15)[
        "optimization"
    ]
    assert limited["recommended"] is None and limited["status"] == "NO_FEASIBLE_OPTION"

    analyst = run(
        "analyst", "analyst", 3, scenario="veritas", question=catalog["sample_question"]
    )
    assert analyst["resolution_status"] == "RESOLVED"
    assert analyst["dispatch"]["response"]["decision"]["status"] == "REVIEW_REQUIRED"
    unrelated = run(
        "abstention", "analyst", 3, scenario="veritas", question="Please do everything."
    )
    assert unrelated["dispatch"] is None
    escaped = run("catalogue-rejection", "gate", 4, key="unapproved")
    assert escaped["error"] == "UNKNOWN_ID"

    graph = run("graph-admitted", "graph", 6, key=SECOND)
    assert (
        graph["graph_status"] == "LIVE_NEO4J" and graph["counts"]["foreign_edges"] == 0
    )
    assert graph["counts"]["ledger"] == proof["ledger_snapshot_fingerprint"]
    out = run("graph-withdrawn", "graph", 7)
    assert out["graph_status"] == "LIVE_NEO4J" and out["scope"] != graph["scope"]
    assert not any(e["relation"] == "admittedWitness" for e in out["edges"])
    history = run("history", "history", 4)
    assert history == run("history-again", "history", 4)
    assert run("reset", "reset", 15) == initial == run("initial-again", "combined", 4)

    path.mkdir(exist_ok=True, parents=True)
    (path / "http-demonstration.json").write_text(
        json.dumps(cases, indent=2, sort_keys=True) + "\n"
    )
    (path / "latencies.json").write_text(
        json.dumps(clocks, indent=2, sort_keys=True) + "\n"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
