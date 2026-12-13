"""CLI entry point for AION D004-A Person 4 Context Engineering."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .models import ResolutionStatus
from .pipeline.resolver import ContextResolver
from .pipeline.stage08_schema_validation import ContractValidator


def _root_dir() -> Path:
    return Path(__file__).resolve().parents[2]


def cmd_resolve(question: str) -> int:
    resolver = ContextResolver()
    transcript = resolver.resolve(question)
    print(transcript.model_dump_json(indent=2))
    return 0 if transcript.status == ResolutionStatus.RESOLVED else 2


def cmd_evaluate_dataset(dataset_path: Path) -> int:
    resolver = ContextResolver()
    rows = json.loads(dataset_path.read_text(encoding="utf-8"))
    passed = 0
    failures: list[str] = []
    for row in rows:
        transcript = resolver.resolve(row["question"])
        ok = True
        if transcript.status.value != row["expected_status"]:
            ok = False
            failures.append(
                f"{row['id']}: expected status {row['expected_status']}, got {transcript.status.value}"
            )
        if row.get("expected_intent") is not None and transcript.stage01_intent.intent_id != row["expected_intent"]:
            ok = False
            failures.append(
                f"{row['id']}: expected intent {row['expected_intent']}, got {transcript.stage01_intent.intent_id}"
            )
        if ok:
            passed += 1
    print(json.dumps({"total": len(rows), "passed": passed, "failures": failures}, indent=2))
    return 0 if not failures else 1


def cmd_validate_examples(examples_dir: Path) -> int:
    validator = ContractValidator()
    checked = 0
    failures: list[str] = []
    for path in sorted(examples_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        version = data.get("schema_version")
        if version == "veritas.1":
            op = data["query"]["op"]
        elif version == "prevent.1":
            op = "gate"
        elif version == "dashboard.1":
            op = data["op"]
        else:
            failures.append(f"{path.name}: unknown schema_version {version!r}")
            continue
        report = validator.validate(version, op, data)
        if not report.valid:
            failures.append(f"{path.name}: {report.errors}")
        checked += 1
    print(json.dumps({"checked": checked, "failures": failures}, indent=2))
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AION Person 4 Context Engineering CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_res = sub.add_parser("resolve", help="Resolve a natural-language question through all 10 stages")
    p_res.add_argument("question", type=str)

    p_ds = sub.add_parser("evaluate-dataset", help="Run all questions in dataset/questions.json")
    p_ds.add_argument("--dataset", type=Path, default=_root_dir() / "dataset" / "questions.json")

    p_ex = sub.add_parser("validate-examples", help="Validate example structured requests against D004-A schemas")
    p_ex.add_argument("--examples", type=Path, default=_root_dir() / "examples" / "valid_requests")

    args = parser.parse_args(argv)
    if args.command == "resolve":
        return cmd_resolve(args.question)
    if args.command == "evaluate-dataset":
        return cmd_evaluate_dataset(args.dataset)
    if args.command == "validate-examples":
        return cmd_validate_examples(args.examples)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
