"""Run the offline SENTINEL demonstration or issue one local Command Center request."""

import argparse
import json
from pathlib import Path

from aion.contracts import canonical_json
from aion.cortex.limits import read_bounded
from aion.domains.nexus.vocabulary import checked_index

from .command import run_request
from .demo import demonstrate
from .workflow import run


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/sentinel"))
    parser.add_argument("--nexus", type=Path, default=Path("domains/cybersecurity/nexus"))
    commands = parser.add_subparsers(dest="operation", required=True)
    demo = commands.add_parser("demo")
    demo.add_argument("--out", type=Path, required=True)
    request = commands.add_parser("request")
    request.add_argument("file", type=Path)
    args = parser.parse_args()
    runtime = run(args.nexus, checked_index(args.nexus))
    if args.operation == "request":
        response = run_request(runtime, read_bounded(args.file, 64 * 1024))
        print(canonical_json(response).decode())
        return 0 if response.error is None else 2
    report = demonstrate(runtime, args.adapter, args.out)
    print(json.dumps(report, indent=2, sort_keys=True))
    criteria = report["development_criteria"]
    return int(
        report["passed"] != report["total"]
        or not isinstance(criteria, dict)
        or not all(criteria.values())
    )


if __name__ == "__main__":
    raise SystemExit(main())
