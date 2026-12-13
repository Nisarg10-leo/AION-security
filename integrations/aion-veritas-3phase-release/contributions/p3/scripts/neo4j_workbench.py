"""Local contract-neutral Neo4j fixture/query workbench (not an aion.store API)."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

ROOT = Path(__file__).resolve().parents[1]


def read_env() -> dict[str, str]:
    values = dict(os.environ)
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    return values


def connect():
    env = read_env()
    uri = env.get("NEO4J_URI", "bolt://127.0.0.1:7687")
    user = env.get("NEO4J_USER", "neo4j")
    password = env.get("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("Set NEO4J_PASSWORD in .env or the environment.")
    driver = GraphDatabase.driver(uri, auth=(user, password))
    driver.verify_connectivity()
    return driver


def statements(path: Path) -> list[str]:
    # The fixture/schema files contain one Cypher statement per semicolon.
    content = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines()
                         if not line.lstrip().startswith("//"))
    return [part.strip() for part in content.split(";") if part.strip()]


def query_library() -> dict[str, str]:
    content = (ROOT / "queries.cypher").read_text(encoding="utf-8")
    chunks = re.split(r"(?m)^\s*// @query (Q\d+) ([a-z0-9_]+)\s*$", content)
    result: dict[str, str] = {}
    for i in range(1, len(chunks), 3):
        query_id, name, body = chunks[i], chunks[i + 1], chunks[i + 2]
        body = "\n".join(line for line in body.splitlines()
                          if not line.lstrip().startswith("//")).strip()
        if body.endswith(";"):
            body = body[:-1].rstrip()
        result[f"{query_id} {name}"] = body
    if len(result) != 10:
        raise RuntimeError(f"Expected 10 query sections, found {len(result)}")
    return result


PARAMS: dict[str, dict[str, Any]] = {
    "Q01 create_dependency": {
        "appId": "app:payments-api", "appName": "payments-api",
        "packageId": "pkg:pkg:npm/example-lib", "packageName": "example-lib",
        "normalizedName": "npm/example-lib", "ecosystem": "npm",
        "claimId": "claim:demo:workbench-dependency",
        "revisionId": "rev:demo:workbench-dependency:1", "status": "accepted",
        "txFromSeq": 1, "validFrom": "2026-01-01T00:00:00Z",
        "evidenceIds": ["evidence:synthetic:dependency-1"],
        "sourceIds": ["source:synthetic:vendor"],
    },
    "Q02 vulnerabilities_for_package": {"normalizedName": "npm/example-lib", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
    "Q03 affected_package_versions": {"cveId": "CVE-2099-0001", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
    "Q04 applications_for_vulnerability": {"cveId": "CVE-2099-0001", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
    "Q05 transitive_dependency_paths": {"applicationId": "app:payments-api", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
    "Q06 advisories_for_vulnerability": {"cveId": "CVE-2099-0001"},
    "Q07 reporting_sources": {"cveId": "CVE-2099-0001"},
    "Q08 conflicting_affected_ranges": {"cveId": "CVE-2099-0001", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
    "Q09 historical_claim_revisions": {
        "claimId": "claim:demo:vulnerability-affects-version", "txCutoff": 3,
    },
    "Q10 upgrade_candidates": {"cveId": "CVE-2099-0001", "txCutoff": 2, "validAt": "2026-02-01T00:00:00Z"},
}

EXPECTED_ROWS = {
    "Q01 create_dependency": 1, "Q02 vulnerabilities_for_package": 1,
    "Q03 affected_package_versions": 2, "Q04 applications_for_vulnerability": 1,
    "Q05 transitive_dependency_paths": 2, "Q06 advisories_for_vulnerability": 2,
    "Q07 reporting_sources": 2, "Q08 conflicting_affected_ranges": 1,
    "Q09 historical_claim_revisions": 2, "Q10 upgrade_candidates": 1,
}


def json_default(value: Any) -> str:
    return value.iso_format() if hasattr(value, "iso_format") else str(value)


def profile_metrics(profile: Any) -> dict[str, Any] | None:
    if profile is None:
        return None
    def walk(operator: Any) -> dict[str, Any]:
        if isinstance(operator, dict):
            args = operator.get("args", {})
            return {
                "operator": operator.get("operatorType"),
                "rows": operator.get("rows", args.get("Rows")),
                "db_hits": operator.get("dbHits", args.get("DbHits")),
                "page_cache_hits": operator.get("pageCacheHits", args.get("PageCacheHits")),
                "page_cache_misses": operator.get("pageCacheMisses", args.get("PageCacheMisses")),
                "details": args.get("Details"),
                "children": [walk(child) for child in operator.get("children", [])],
            }
        return {
            "operator": getattr(operator, "operator_type", None),
            "rows": getattr(operator, "rows", None),
            "db_hits": getattr(operator, "db_hits", None),
            "page_cache_hits": getattr(operator, "page_cache_hits", None),
            "page_cache_misses": getattr(operator, "page_cache_misses", None),
            "children": [walk(child) for child in getattr(operator, "children", [])],
        }
    return walk(profile)


def plan_tree(plan: Any) -> dict[str, Any] | None:
    if plan is None:
        return None
    def walk(operator: Any) -> dict[str, Any]:
        if isinstance(operator, dict):
            return {
                "operator": operator.get("operatorType"),
                "details": operator.get("args", {}).get("Details"),
                "children": [walk(child) for child in operator.get("children", [])],
            }
        return {
            "operator": getattr(operator, "operator_type", None),
            "arguments": {key: str(value) for key, value in getattr(operator, "arguments", {}).items()},
            "children": [walk(child) for child in getattr(operator, "children", [])],
        }
    return walk(plan)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "init", "seed", "suite", "experiment"))
    args = parser.parse_args()
    try:
        with connect() as driver:
            with driver.session(database="neo4j") as session:
                if args.command == "check":
                    record = session.run("RETURN 1 AS ok, datetime() AS serverTime").single()
                    component = session.run(
                        "CALL dbms.components() YIELD name, versions, edition "
                        "RETURN name, versions[0] AS version, edition LIMIT 1"
                    ).single()
                    print(json.dumps({"connected": True, "ok": record["ok"],
                                      "serverTime": record["serverTime"].iso_format(),
                                      "component": component["name"], "version": component["version"],
                                      "edition": component["edition"]}))
                elif args.command == "init":
                    for statement in statements(ROOT / "graph/schema.cypher"):
                        session.run(statement).consume()
                    print("Applied preliminary constraints and temporal indexes.")
                elif args.command == "seed":
                    for statement in statements(ROOT / "graph/fixtures/synthetic_demo.cypher"):
                        session.run(statement).consume()
                    print("Loaded clearly labelled synthetic cybersecurity fixture.")
                elif args.command == "suite":
                    suite_results = {}
                    for name, query in query_library().items():
                        result = session.run(query, PARAMS[name])
                        rows = [record.data() for record in result]
                        summary = result.consume()
                        expected = EXPECTED_ROWS[name]
                        if len(rows) != expected:
                            raise RuntimeError(f"{name}: expected {expected} rows, got {len(rows)}")
                        suite_results[name] = rows
                        print(json.dumps({"query": name, "rows": rows,
                                          "elapsed_ms": summary.result_available_after + summary.result_consumed_after},
                                         default=json_default))
                    history = session.run(query_library()["Q09 historical_claim_revisions"], {
                        "claimId": "claim:demo:vulnerability-affects-version", "txCutoff": 1,
                    })
                    historical_rows = list(history)
                    history.consume()
                    if (len(historical_rows) != 1
                            or historical_rows[0]["revisionId"] != "rev:demo:vulnerability-affects-version:1"
                            or historical_rows[0]["status"] != "accepted"):
                        raise RuntimeError("Q09 cutoff 1 did not reconstruct the earlier single revision")
                    print(json.dumps({"temporal_check": "cutoff 1", "revisionCount": len(historical_rows),
                                      "revisionId": historical_rows[0]["revisionId"]}))
                    suite_results["temporal_check_cutoff_1"] = [row.data() for row in historical_rows]
                    auxiliary = {}
                    aux_params = {
                        "entity_by_id": {"id": "vuln:synthetic:CVE-2099-0001"},
                        "claims_for_entity_at_context": {
                            "entityId": "vuln:synthetic:CVE-2099-0001", "txCutoff": 3,
                            "validAt": "2026-02-01T00:00:00Z", "includeUnknownValidity": False,
                            "claimIds": ["claim:demo:vulnerability-affects-version",
                                         "claim:demo:registry-affected-range"],
                        },
                        "multi_hop_supported_paths": {
                            "applicationId": "app:payments-api", "txCutoff": 2,
                            "validAt": "2026-02-01T00:00:00Z",
                        },
                    }
                    expected_aux = {"entity_by_id": 1, "claims_for_entity_at_context": 3,
                                    "multi_hop_supported_paths": 2}
                    for name, parameters in aux_params.items():
                        query_file = ROOT / "graph/queries" / f"{name}.cypher"
                        query = "\n".join(line for line in query_file.read_text(encoding="utf-8").splitlines()
                                            if not line.lstrip().startswith("//"))
                        rows = [record.data() for record in session.run(query, parameters)]
                        if len(rows) != expected_aux[name]:
                            raise RuntimeError(f"{name}: expected {expected_aux[name]} rows, got {len(rows)}")
                        auxiliary[name] = rows
                        print(json.dumps({"query": f"auxiliary/{name}", "rows": rows}, default=json_default))
                    suite_results["auxiliary_queries"] = auxiliary
                    result_file = ROOT / "docs/query-suite-results.json"
                    result_file.write_text(json.dumps(suite_results, indent=2, default=json_default) + "\n",
                                           encoding="utf-8")
                    print(f"Saved {result_file.relative_to(ROOT)}")
                elif args.command == "experiment":
                    session.run("UNWIND range(1, 5000) AS i "
                                "MERGE (p:PackageProbe {id: 'index-probe:' + toString(i)}) "
                                "SET p.normalizedName = 'probe/package-' + toString(i)").consume()
                    params = {"normalizedName": "probe/package-4200"}
                    query = "MATCH (p:PackageProbe {normalizedName: $normalizedName}) RETURN p.id AS id"
                    existing = session.run("SHOW INDEXES YIELD name "
                                           "WHERE name = 'package_probe_name' RETURN count(*) > 0 AS exists").single()["exists"]
                    before_plan = session.run("EXPLAIN " + query, params).consume()
                    before = session.run("PROFILE " + query, params)
                    before_rows = [record.data() for record in before]
                    before_summary = before.consume()
                    session.run("CREATE INDEX package_probe_name IF NOT EXISTS "
                                "FOR (p:PackageProbe) ON (p.normalizedName)").consume()
                    session.run("CALL db.awaitIndexes(30)").consume()
                    after_plan = session.run("EXPLAIN " + query, params).consume()
                    after = session.run("PROFILE " + query, params)
                    after_rows = [record.data() for record in after]
                    after_summary = after.consume()
                    for statement in statements(ROOT / "graph/indexes.cypher"):
                        session.run(statement).consume()
                    session.run("CALL db.awaitIndexes(30)").consume()
                    report = {
                        "query": query,
                        "fixture_size": 5000,
                        "pre_index_absent": not existing,
                        "fixture_size_note": "Synthetic plan comparison; single-run latency is not a benchmark.",
                        "before_index": {"rows": before_rows,
                                         "available_ms": before_summary.result_available_after,
                                         "plan": plan_tree(before_plan.plan),
                                         "profile": profile_metrics(before_summary.profile)},
                        "after_index": {"rows": after_rows,
                                        "available_ms": after_summary.result_available_after,
                                        "plan": plan_tree(after_plan.plan),
                                        "profile": profile_metrics(after_summary.profile)},
                    }
                    out = ROOT / "docs/indexing-experiment-results.json"
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_text(json.dumps(report, indent=2, default=json_default) + "\n", encoding="utf-8")
                    print(json.dumps(report, indent=2, default=json_default))
                    print(f"Saved {out.relative_to(ROOT)}")
    except Exception as exc:  # Surface actionable local setup/driver errors.
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
