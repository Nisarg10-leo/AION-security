"""Replay and review the next accepted event in the synthetic VERITAS fixture."""

import json
from pathlib import Path
from typing import Any

from aion_person5 import Person5Controller


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "integrations/aion-d004a-release/common/source/domains/cybersecurity/veritas"


def decision_summary(decision: Any) -> dict[str, str]:
    return {
        "decision_id": decision.decision_id,
        "status": decision.status,
        "exposure_status": decision.exposure.status,
    }


def main() -> None:
    controller = Person5Controller.open(ADAPTER, "veritas")
    initial = controller.load("veritas")
    review = controller.review_next_event(initial)

    changes = []
    for envelope in review.explanations:
        result = envelope.analytical
        if result is None:
            continue
        changes.extend(
            {
                "decision_id": item.decision_id,
                "previous_state": item.previous_state,
                "current_state": item.current_state,
                "invalidated_assumptions": list(item.invalidated_assumptions),
                "changed_evidence": list(item.changed_evidence),
                "review_action": item.review_action,
            }
            for item in result.changes
        )

    payload = {
        "initial_state": initial.state.model_dump(mode="json") if initial.state else None,
        "next_accepted_request_id": initial.next_accepted_request_id,
        "controller_action": review.replay.action,
        "replayed_request_id": review.replay.accepted_request_id,
        "result_state": (
            review.replay.response.state.model_dump(mode="json")
            if review.replay.response.state
            else None
        ),
        "decisions": [decision_summary(item) for item in review.decisions.decisions]
        if review.decisions is not None
        else [],
        "decision_changes": changes,
    }
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
