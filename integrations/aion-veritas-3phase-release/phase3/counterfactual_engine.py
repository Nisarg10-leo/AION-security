"""Delegate budgeted defensive options to frozen Core with explicit scenario cost inputs."""

from time import perf_counter

from aion.domains.veritas.counterfactual import optimize, proven_effect
from aion.domains.veritas.demo import CHEAP, FULL, options


def mitigation(app, downtime):
    stamp = perf_counter()
    runtime, _ = app.legacy("veritas")
    frame = runtime.frame(4)
    base = options()
    actions = tuple(
        item.model_copy(
            update={"estimated_cost_units": 220, "estimated_downtime_minutes": 30}
        )
        if item.option_id == FULL
        else item
        for item in base.actions
    )
    given = base.model_copy(
        update={"actions": actions, "max_downtime_minutes": downtime}
    )
    result = optimize(frame, given)
    options_summary = []
    for option in given.actions:
        effect = proven_effect(
            frame, option.option_id, set(given.required_assessment_ids)
        )
        options_summary.append(
            {
                "id": "OPT-D" if option.option_id == FULL else option.option_id,
                "core_id": option.option_id,
                "cost_units": option.estimated_cost_units,
                "downtime_minutes": option.estimated_downtime_minutes,
                "status": "VERIFIED_EFFECT"
                if effect.evidenced
                else "REJECTED_UNVERIFIED",
            }
        )
    assert any(
        x["core_id"] == CHEAP and x["status"] == "REJECTED_UNVERIFIED"
        for x in options_summary
    )
    best = result.recommended
    return {
        "status": result.status,
        "budget_minutes": downtime,
        "candidate_options": options_summary,
        "recommended": None
        if best is None
        else {
            "options": ["OPT-D" if key == FULL else key for key in best.options],
            "core_option_ids": best.options,
            "cost_units": best.cost_units,
            "downtime_minutes": best.downtime_minutes,
        },
        "core": result.model_dump(mode="json"),
        "elapsed_ms": round((perf_counter() - stamp) * 1000, 3),
    }
