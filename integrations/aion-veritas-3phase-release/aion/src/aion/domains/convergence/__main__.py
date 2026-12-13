"""Execute the pinned D004-A local dashboard and Neo4j export."""

import argparse
from pathlib import Path

from aion.cortex.limits import read_bounded

from .graph import create
from .runtime import DashboardResponse, Runtime, handle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/veritas"))
    sub = parser.add_subparsers(dest="command", required=True)
    request = sub.add_parser("request")
    request.add_argument("file", type=Path)
    graph = sub.add_parser("graph-export")
    graph.add_argument("--scenario", choices=("veritas", "prevent"), default="prevent")
    graph.add_argument("--sequence", type=int, default=2)
    graph.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "request":
        try:
            wire = read_bounded(args.file, 64 * 1024)
        except (ValueError, OSError):
            wire = b""
        response = DashboardResponse.from_json(handle(args.adapter, wire))
        print(response.model_dump_json(indent=2))
        return (
            0
            if response.error is None
            and (response.analytical is None or response.analytical.error is None)
            else 2
        )
    runtime = Runtime(args.adapter, args.scenario)
    data = create(runtime, args.sequence)
    data.write(args.out, runtime.session.index)
    print(f"Exported {len(data.nodes)} nodes, {len(data.edges)} edges, scope {data.scope}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
