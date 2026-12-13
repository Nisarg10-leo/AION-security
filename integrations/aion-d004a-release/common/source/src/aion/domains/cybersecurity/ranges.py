"""Deterministic OSV-style PyPI public-release applicability, from normalized fields."""

from typing import Annotated, Literal

from packaging.version import Version
from pydantic import Field

from aion.contracts.base import Model, Text

from .identity import canonical_purl, public_version

EventKind = Literal["introduced", "fixed", "last_affected", "limit"]
Outcome = Literal["MATCH", "NO_MATCH", "UNKNOWN", "INVALID_RANGE", "UNSUPPORTED_RANGE"]


class Event(Model):
    kind: EventKind
    version: Text


class Range(Model):
    type: Text
    events: Annotated[tuple[Event, ...], Field(max_length=256)] = ()


class Affected(Model):
    package: Text
    ranges: Annotated[tuple[Range, ...], Field(max_length=32)] = ()
    versions: Annotated[tuple[Text, ...], Field(max_length=256)] = ()


class Applicability(Model):
    outcome: Outcome
    reason: Text
    normalized_version: str | None = None
    matched_ranges: tuple[int, ...] = ()
    explicit_match: bool = False
    unsupported_types: tuple[str, ...] = ()


def _match(range_spec: Range, value: Version) -> bool:
    kinds = {event.kind for event in range_spec.events}
    if "introduced" not in kinds or {"fixed", "last_affected"} <= kinds:
        raise ValueError("events require an introduction and one kind of closing boundary")
    limits = [event.version for event in range_spec.events if event.kind == "limit"]
    finite_limits = tuple(public_version(limit) for limit in limits if limit != "*")
    transitions = [
        (
            None
            if event.kind == "introduced" and event.version == "0"
            else public_version(event.version),
            event.kind,
        )
        for event in range_spec.events
        if event.kind != "limit"
    ]
    transitions.sort(
        key=lambda event: (event[0] is not None, event[0] or Version("0"), event[1] != "introduced")
    )
    opened = False
    start: Version | None = None
    matched = False
    prior_close: Version | None = None
    for at, kind in transitions:
        if kind == "introduced":
            if opened or (prior_close is not None and (at is None or at <= prior_close)):
                raise ValueError("ambiguous or overlapping range transitions")
            start = at
            opened = True
            continue
        if not opened or at is None or (kind == "fixed" and start == at):
            raise ValueError("closing boundary requires a nonempty preceding interval")
        within = start is None or value >= start
        matched |= within and (value < at if kind == "fixed" else value <= at)
        prior_close = at
        opened = False
    if opened and (start is None or value >= start):
        matched = True
    return matched and (
        not limits or "*" in limits or any(value < limit for limit in finite_limits)
    )


def evaluate(affected: Affected, target_package: str, version: str | None) -> Applicability:
    try:
        target = canonical_purl(target_package)
        source = canonical_purl(affected.package)
    except ValueError as error:
        return Applicability(outcome="UNKNOWN", reason=str(error))
    if target != source:
        return Applicability(
            outcome="NO_MATCH", reason="different package identity; this entry does not cover it"
        )
    if not target.startswith("pkg:pypi/"):
        return Applicability(
            outcome="UNSUPPORTED_RANGE",
            reason="only PyPI public release comparison is supported",
            unsupported_types=tuple(sorted({item.type for item in affected.ranges})),
        )
    if version is None:
        return Applicability(outcome="UNKNOWN", reason="package version is missing")
    try:
        value = public_version(version)
    except ValueError as error:
        return Applicability(outcome="UNKNOWN", reason=str(error))
    unsupported = tuple(sorted({item.type for item in affected.ranges if item.type != "ECOSYSTEM"}))
    try:
        explicit = value in {public_version(item) for item in affected.versions}
        matched = tuple(
            i
            for i, item in enumerate(affected.ranges)
            if item.type == "ECOSYSTEM" and _match(item, value)
        )
    except ValueError as error:
        return Applicability(
            outcome="INVALID_RANGE",
            reason=str(error),
            normalized_version=str(value),
            unsupported_types=unsupported,
        )
    if explicit or matched:
        return Applicability(
            outcome="MATCH",
            reason="included by this affected entry",
            matched_ranges=matched,
            explicit_match=explicit,
            normalized_version=str(value),
            unsupported_types=unsupported,
        )
    if unsupported:
        return Applicability(
            outcome="UNSUPPORTED_RANGE",
            reason="unsupported range could affect the result",
            normalized_version=str(value),
            unsupported_types=unsupported,
        )
    if not (affected.ranges or affected.versions):
        return Applicability(
            outcome="UNKNOWN",
            reason="entry has no applicability information",
            normalized_version=str(value),
            unsupported_types=unsupported,
        )
    return Applicability(
        outcome="NO_MATCH",
        reason="outside the supplied evaluated range and explicit versions",
        normalized_version=str(value),
        unsupported_types=unsupported,
    )
