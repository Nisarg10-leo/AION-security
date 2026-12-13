"""Run the local conformance, historical query and engineering commands."""

import argparse
import json
import sys
from pathlib import Path

from .cortex.adapter import check_adapter
from .cortex.experiments import run_experiments
from .cortex.limits import read_bounded
from .mnemosyne.contracts import EventLog, TemporalQuery
from .mnemosyne.experiments import run_experiments as run_temporal_experiments
from .mnemosyne.store import TemporalStore
from .plasticity.experiments import run_experiments as run_plasticity_experiments
from .synapse.experiments import run_experiments as run_synapse_experiments


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    adapter = commands.add_parser("validate-adapter")
    adapter.add_argument("directory", type=Path)
    experiments = commands.add_parser("cortex-experiments")
    experiments.add_argument("--fixtures", type=Path, default=Path("domains/fixtures"))
    temporal = commands.add_parser("mnemosyne-experiments")
    temporal.add_argument("--fixtures", type=Path, default=Path("domains/fixtures"))
    synapse = commands.add_parser("synapse-experiments")
    synapse.add_argument("--fixtures", type=Path, default=Path("domains/fixtures"))
    plasticity = commands.add_parser("plasticity-experiments")
    plasticity.add_argument("--fixtures", type=Path, default=Path("domains/fixtures"))
    query = commands.add_parser("temporal-query")
    query.add_argument("event_log", type=Path)
    query.add_argument("query", type=Path)
    args = parser.parse_args()
    if args.command == "validate-adapter":
        decision = check_adapter(args.directory)
        print(decision.model_dump_json(indent=2))
        return {"VALIDATED": 0, "QUARANTINED": 1, "REJECTED": 2}[decision.outcome]
    if args.command == "temporal-query":
        try:
            data = read_bounded(args.event_log, EventLog.max_wire_bytes)
            model = EventLog.from_json(data)
            spec = TemporalQuery.from_json(read_bounded(args.query, TemporalQuery.max_wire_bytes))
            token = object()
            store = TemporalStore(model.domain_id, write_token=token)
            store.replay(data, write_token=token)
        except (OSError, ValueError, RecursionError) as error:
            print(f"Historical query rejected: {error}", file=sys.stderr)
            return 2
        print(store.query(spec).model_dump_json(indent=2))
        return 0
    runner = {
        "mnemosyne-experiments": run_temporal_experiments,
        "synapse-experiments": run_synapse_experiments,
        "plasticity-experiments": run_plasticity_experiments,
        "cortex-experiments": run_experiments,
    }[args.command]
    report, ok = runner(args.fixtures)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
