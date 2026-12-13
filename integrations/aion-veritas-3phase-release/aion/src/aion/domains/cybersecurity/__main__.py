"""Run the local D001 synthetic experiment suite."""

import argparse
import json
from pathlib import Path

from . import evolution, sample
from .domain import load_domain
from .experiments import run


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path)
    parser.add_argument("--build-fixtures", action="store_true")
    args = parser.parse_args()
    root = args.repo / "domains" / "cybersecurity"
    if args.build_fixtures:
        sample.write_inputs(root)
    bundle = load_domain(root)
    if args.build_fixtures:
        evolution.write_inputs(root, bundle)
    report, ok = run(
        root, args.repo, args.out or root / "results", bundle, build_fixtures=args.build_fixtures
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
