"""Live HTTP acceptance checks and timings for the three-phase demo."""

import argparse
import json
from pathlib import Path
from statistics import median
from time import perf_counter
from urllib.request import Request, urlopen

OPS = {
    "inventory": ("GET", "/api/phase1"),
    "quarantine": ("POST", "/api/phase2/review"),
    "initial": ("GET", "/api/phase3/initial"),
    "control_test": ("POST", "/api/phase3/control-test"),
    "guardrails": ("GET", "/api/phase3/guardrails"),
    "options_30": ("GET", "/api/phase3/mitigation?max_downtime_min=30"),
    "options_2": ("GET", "/api/phase3/mitigation?max_downtime_min=2"),
    "patch_review": ("GET", "/api/phase3/patch-review"),
}


def call(base, op):
    method, path = op
    start = perf_counter()
    with urlopen(Request(base + path, method=method), timeout=90) as response:
        assert response.status == 200
        result = json.load(response)
    return result, round((perf_counter() - start) * 1000, 3)


def measure(base, repeats=3):
    data, measurements = {}, {}
    for name, op in OPS.items():
        call(base, op)
        timings = []
        engine = []
        for _ in range(repeats):
            result, elapsed = call(base, op)
            data[name] = result
            timings.append(elapsed)
            if "elapsed_ms" in result:
                engine.append(result["elapsed_ms"])
        measurements[name] = {
            "http_ms_samples": timings,
            "http_ms_median": round(median(timings), 3),
            "observed_runtime_ms_samples": engine,
            "observed_runtime_ms_median": round(median(engine), 3) if engine else None,
        }
    delta = data["control_test"]
    gate = data["quarantine"]["results"]
    collection = data["inventory"]
    expected = {
        (r["package"], r["version"], r["advisory"]) for r in collection["matches"]
    }
    graph = collection["graph"]
    counts_match = {
        (r["package"], r["version"], r["advisory"]) for r in graph.get("matches", [])
    } == expected
    checks = {
        "shacl_inventory_and_bounded_matches": collection["shape_status"] == "CONFORMS"
        and len(expected) == 2,
        "snapshot_reference_contains_four_advisories": len(collection["advisories"])
        == 4,
        "trusted_projection_parity": graph["state"] == "LIVE_NEO4J" and counts_match,
        "unknown_advisory_rejected": gate["invented"]["status"] == "STRUCTURE_REJECTED",
        "isolated_service_rejected": gate["isolated"]["status"] == "NO_NETWORK_PATH",
        "active_review_control_holds": gate["control"]["status"]
        == "BLOCKED_BY_ACTIVE_CONTROL",
        "recognized_proposal_still_quarantined": gate["eligible_for_review"]["status"]
        == "REVIEW_REQUIRED"
        and all(row["admissionStatus"] == "QUARANTINED" for row in gate.values()),
        "initial_three_decisions_supported": all(
            i["status"] == "SUPPORTED_UNDER_POLICY"
            for i in data["initial"]["decisions"]
        ),
        "zero_new_advisories_and_expected_review_flips": delta["new_advisories"] == 0
        and [r["after"] for r in delta["decisions"]]
        == ["REVIEW_REQUIRED", "REVIEW_REQUIRED", "SUPPORTED_UNDER_POLICY"],
        "prevent_blocks_control_loss": delta["gate"]["status"]
        == "BLOCK_UNDER_MODELED_POLICY",
        "guardrail_retired_and_reactivated": [
            i["status"] for i in data["guardrails"]["rows"]
        ]
        == [
            "ACTIVE",
            "HELD_FOR_REVIEW",
            "RETIRED",
            "ACTIVE",
        ],
        "opt_d_30_minutes": data["options_30"]["recommended"]["options"] == ["OPT-D"]
        and data["options_30"]["recommended"]["downtime_minutes"] == 30,
        "cheap_unverified_rejected": any(
            i["status"] == "REJECTED_UNVERIFIED"
            for i in data["options_30"]["candidate_options"]
        ),
        "two_minute_budget_infeasible": data["options_2"]["status"]
        == "NO_FEASIBLE_OPTION",
        "ivanti_co_remediation_review": [
            i["status"] for i in data["patch_review"]["rows"]
        ]
        == [
            "INDIVIDUAL_PATCH_REVIEW",
            "INDIVIDUAL_PATCH_REVIEW",
            "JOINT_PATCH_REVIEW_REQUIRED",
            "INDIVIDUAL_PATCH_REVIEW",
        ],
    }
    if graph["state"] in {"NOT_LOADED", "GRAPH_UNAVAILABLE"}:
        checks["trusted_projection_parity"] = None
    contribution = gate["eligible_for_review"]["proposal"]["proposedBy"]
    return {
        "entrypoint": base,
        "warmup_calls_per_operation": 1,
        "measured_calls_per_operation": repeats,
        "provider_observed": contribution,
        "phase1_source_snapshot": collection["snapshot_sha256"],
        "graph_status": graph["state"],
        "measurement": "Single local fixture. HTTP includes transfer and JSON parsing. Core elapsed excludes client transfer.",
        "outcome": {
            "t1": [row["status"] for row in data["initial"]["decisions"]],
            "t2": [row["after"] for row in delta["decisions"]],
            "zero_new_advisories": delta["new_advisories"],
            "change_verdict": delta["gate"]["status"],
            "option_30": data["options_30"]["recommended"],
            "option_2": data["options_2"]["status"],
        },
        "checks": {
            key: ("PASS" if result else "NOT_RUN" if result is None else "FAIL")
            for key, result in checks.items()
        },
        "measurements": measurements,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--repeats", type=int, default=3, choices=range(1, 11))
    parser.add_argument(
        "--output", type=Path, default=Path("verification/three-phase-results.json")
    )
    args = parser.parse_args()
    result = measure(args.url, args.repeats)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    args.output.write_text(output)
    print(output, end="")
    return int("FAIL" in result["checks"].values())


if __name__ == "__main__":
    raise SystemExit(main())
