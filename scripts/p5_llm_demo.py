"""Route one analyst task to a bounded local Core operation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from aion_person5 import OllamaPlanner, Person5Agent, Person5Controller, summarize_run

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "integrations/aion-d004a-release/common/source/domains/cybersecurity/veritas"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("task", help="analyst task to route to a bounded Core operation")
    parser.add_argument("--scenario", choices=("veritas", "prevent"), default="veritas")
    parser.add_argument(
        "--allow-fixture-advance",
        action="store_true",
        help="allow review_next_event to advance one synthetic VERITAS fixture event",
    )
    args = parser.parse_args()

    controller = Person5Controller.open(ADAPTER, args.scenario)
    current = controller.load(args.scenario)
    run = Person5Agent(controller, OllamaPlanner.from_environment()).run(
        args.task,
        current,
        allow_fixture_advance=args.allow_fixture_advance,
    )
    print(json.dumps(summarize_run(run), indent=2))


if __name__ == "__main__":
    main()
