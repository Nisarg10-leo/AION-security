"""Four defensive patch-review cases for a fixed, co-disclosed advisory pair."""

from time import perf_counter

PAIR = ("CVE-2023-46805", "CVE-2024-21887")


def patch_reviews(advisories):
    begin = perf_counter()
    for identifier in PAIR:
        if identifier not in advisories:
            raise ValueError("A public advisory reference is missing")
    cases = (
        ("second-only", (PAIR[1],), ()),
        ("first-only", (PAIR[0],), ()),
        ("both-open", PAIR, ()),
        ("one-verified-patch", PAIR, (PAIR[0],)),
    )
    rows = []
    for case, listed, patched in cases:
        open_items = sorted(set(listed) - set(patched))
        status = (
            "JOINT_PATCH_REVIEW_REQUIRED"
            if set(open_items) == set(PAIR)
            else "INDIVIDUAL_PATCH_REVIEW"
        )
        rows.append(
            {
                "case": case,
                "listed": listed,
                "fixture_verified_patch": patched,
                "open_advisories": open_items,
                "status": status,
            }
        )
    return {
        "scenario": "STAGED_PATCH_REVIEW",
        "public_joint_disclosure_date": "2024-01-10",
        "premise": "Staged patch observations for one synthetic inventory. Each open advisory needs independent review.",
        "public_sources": sorted(
            {source for key in PAIR for source in advisories[key]["sources"]}
        ),
        "rows": rows,
        "elapsed_ms": round((perf_counter() - begin) * 1000, 3),
    }
