"""Local VERITAS and COUNTERFACTUAL demonstration, comparison and integration CLI."""

import argparse
import json
from pathlib import Path

from aion.mnemosyne.contracts import EventLog

from . import fixture as f
from .api import handle
from .demo import build, demonstrate, write
from .engine import Session
from .evaluation import compare
from .vocabulary import checked_index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/veritas"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--build-fixtures", action="store_true")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("demo")
    commands.add_parser("evaluate")
    request = commands.add_parser("request")
    request.add_argument("file", type=Path)
    request.add_argument("--event-log", type=Path)
    args = parser.parse_args()
    root = args.adapter
    index = build(root) if args.build_fixtures else checked_index(root)
    if args.command == "request":
        ledger, token = f.store()
        path = args.event_log or root / "integration" / "EventLog.json"
        if path.stat().st_size > EventLog.max_wire_bytes:
            raise ValueError("the supplied event log exceeds the temporal wire cap")
        ledger.replay(path.read_bytes(), write_token=token)
        if args.file.stat().st_size > 64 * 1024:
            raw = b""
        else:
            raw = args.file.read_bytes()
        print(handle(Session(ledger, index), raw).decode())
        return 0
    if args.command == "evaluate":
        result = compare(root, index)
        passed = True
    else:
        result = demonstrate(root, index, root / "integration" if args.build_fixtures else None)
        checks = result["checks"]
        passed = isinstance(checks, dict) and all(checks.values())
    if args.out is not None:
        write(args.out, result)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
