"""Run NEXUS synthetic development experiments or service a local typed request."""

import argparse
import json
from pathlib import Path

from aion.contracts import canonical_json
from aion.cortex.limits import read_bounded
from aion.mnemosyne.contracts import EventLog

from .demo import build_inputs, demonstration, read_inputs, run_request, save
from .engine import NexusSession
from .fixture import capture, fresh
from .vocabulary import checked_index, generate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/nexus"))
    parser.add_argument("--build-fixtures", action="store_true")
    parser.add_argument("--out", type=Path)
    commands = parser.add_subparsers(dest="operation")
    commands.add_parser("demo")
    request = commands.add_parser("request")
    request.add_argument("file", type=Path)
    args = parser.parse_args()
    root = args.adapter
    if args.build_fixtures:
        generate(root.parent / "veritas", root)
    index = checked_index(root)
    if args.build_fixtures:
        build_inputs(root, capture(index))
    if args.operation == "request":
        ledger, token = fresh(index)
        ledger.replay(
            read_bounded(root / "integration" / "EventLog.json", EventLog.max_wire_bytes),
            write_token=token,
        )
        response = run_request(
            NexusSession(ledger, index),
            read_inputs(root, index),
            read_bounded(args.file, 64 * 1024),
        )
        print(canonical_json(response).decode())
        return 0 if response.error is None else 2
    report = demonstration(root, index, export=args.build_fixtures)
    if args.out is not None:
        save(args.out, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
