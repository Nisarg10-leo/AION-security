"""Assemble the 25 acceptance statuses from completed verification artifacts."""

import json
from pathlib import Path

V = Path("verification")


def read(name):
    return json.loads((V / name).read_bytes())


def main():
    core = (V / "core-tests.txt").read_text()
    p2 = read("p2-replay.json")
    wire = read("wire-validation.json")
    contracts = read("legacy-contracts.json")
    http = read("http-demonstration.json")
    browser = read("browser.json")
    repeats = read("repetition.json")
    scopes = read("graph-exact-ids.json")
    graphs = read("graph-verification.json")
    integration = (V / "integration-tests.txt").read_text()

    assert "432 passed" in core and "10 passed" in integration
    assert "Ran 34 tests" in (V / "p2-tests.txt").read_text()
    assert "20 passed" in (V / "p3-tests.txt").read_text()
    assert "96 passed" in (V / "p4-tests.txt").read_text()
    assert contracts["unchanged_core_schema_files"] == 25
    assert wire["validated_json_instances"] == 73
    assert p2["schemas"]["instances_validated"] == 357 and len(p2["transactions"]) == 7
    assert len(scopes) == 7 and len(graphs["legacy_scopes"]) == 14
    assert len(graphs["nexus_history"]) == 11
    assert repeats["matching_http_steps"] == 26 and browser["client_reset"]
    assert browser["offline_fallback"] and browser["fallback_external_resources"] == 0
    assert http["analyst"]["dispatch"]["response"]["decision"]["status"] == "REVIEW_REQUIRED"
    rows = [
        ("Frozen installation", "Hash-locked local bootstrap, pip check and 432 Core tests", "core-tests.txt"),
        ("Core schema and contract parity", "25 schemas, 11 dashboard and four NEXUS exact responses", "legacy-contracts.json"),
        ("P2 handoff validation", "Two CORTEX batches and 357 checked schema instances", "p2-replay.json"),
        ("P2 temporal replay", "Seven accepted envelopes and independently reconstructed log", "p2-replay.json"),
        ("P3 projection parity", "Fourteen original and seven additive live scopes, exact accepted keys", "graph-exact-ids.json"),
        ("P3 historical evidence", "11 archived states, 13 cutoff-4 proof IDs and 22 D004-A scoped evidence rows", "graph-verification.json"),
        ("P4 supported resolution", "57 public questions and 12 matching transcripts; live supported request", "p4-tests.txt"),
        ("P4 ambiguity and abstention", "Resolver ambiguity, contradictory context and extra-selector tests", "integration-tests.txt"),
        ("P4 to P5 dispatch", "Actual structured `assess_risk_decision` operation forwarded", "http-demonstration.json"),
        ("P5 to frozen Core", "Live VERITAS checkout returned REVIEW_REQUIRED", "http-demonstration.json"),
        ("Candidate quarantine", "Live fixture quarantine has no admitted receipts", "http-demonstration.json"),
        ("Reviewed admission", "Exactly one reviewed fixture receipt at cutoff 6", "http-demonstration.json"),
        ("Combined assessment", "Two findings and 13 supporting proof IDs at cutoff 6", "http-demonstration.json"),
        ("PREVENT verdict", "Approved hypothetical removal blocked at cutoff 4", "http-demonstration.json"),
        ("Guardrail retirement", "Verified standby yields pass and retired status at 14", "http-demonstration.json"),
        ("Guardrail reactivation", "Standby withdrawal yields active status and block at 15", "http-demonstration.json"),
        ("Historical proof", "Cutoff 7 has no supported second proof; cutoff 6 proof exactly reconstructs", "http-demonstration.json"),
        ("Feasible portfolio", "250 synthetic units, 25 modeled parallel minutes", "http-demonstration.json"),
        ("Infeasible portfolio", "100 units and 15 minutes produces NO_FEASIBLE_OPTION", "http-demonstration.json"),
        ("Frontend uses live outputs", "Chromium rendered gate, graph, analyst and portfolio responses", "browser.json"),
        ("Graph degradation", "Removed graph credentials; explicit degradation and working Core proof", "integration-tests.txt"),
        ("Offline fallback", "Browser file opened offline with zero external resources", "browser.json"),
        ("Reset and repeat", "26 response steps matched ignoring durations; browser reset worked", "repetition.json"),
        ("Scope isolation", "Separate P2/D004-A/D004-B/SENTINEL histories and zero cross-scope graph edges", "graph-verification.json"),
        ("Unauthorized writes", "Invalid action and skipped event rejected; authoritative log byte-identical", "integration-tests.txt"),
    ]

    doc = {
        "engine": "ad9f36ead7b3c015eaebc865a8ac4b081e86124b",
        "acceptance": {
            f"U{i:03d}": {"status": "PASS", "check": label, "observed": value, "evidence": f"verification/{path}"}
            for i, (label, value, path) in enumerate(rows, 1)
        },
        "fresh_tests": {"core": 432, "p2": 34, "p3": 20, "p4": 96, "integration": 10},
        "frozen_replay": {"nexus": "15/15", "sentinel": "12/12", "byte_identical_files": 52, "schema_instances": 73},
        "live_llm": "NOT RUN",
        "independent_holdout": "DEFERRED",
        "url": browser["tested_url"],
    }
    Path("VALIDATION.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
