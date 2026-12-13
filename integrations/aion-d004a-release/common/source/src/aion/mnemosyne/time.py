"""Half-open valid intervals with explicitly unknown or unlimited bounds."""

from datetime import datetime
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from aion.contracts.base import Model, Timestamp
from aion.contracts.knowledge import KnownValidity, UnknownValidity, ValidTime

Membership = Literal["definite", "possible", "outside"]


class ExactInterval(Model):
    """A null bound is unlimited. Both boundaries are known in this sense."""

    start: Timestamp | None
    end: Timestamp | None

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.start is not None and self.end is not None and self.end <= self.start:
            raise ValueError("interval endpoints must be strictly increasing")
        return self

    def includes(self, instant: datetime) -> bool:
        return (self.start is None or self.start <= instant) and (
            self.end is None or instant < self.end
        )

    def subtract(self, scope: "ExactInterval") -> tuple["ExactInterval", ...] | None:
        """Return residual windows, or None if scope is outside this window."""
        if self.start is not None and (scope.start is None or scope.start < self.start):
            return None
        if self.end is not None and (scope.end is None or self.end < scope.end):
            return None
        remainder = []
        if scope.start != self.start:
            remainder.append(ExactInterval(start=self.start, end=scope.start))
        if scope.end != self.end:
            remainder.append(ExactInterval(start=scope.end, end=self.end))
        return tuple(remainder)


class KnownBoundary(Model):
    kind: Literal["known"]
    at: Timestamp


class OtherBoundary(Model):
    kind: Literal["unbounded", "unknown"]


Boundary = Annotated[KnownBoundary | OtherBoundary, Field(discriminator="kind")]


class IntervalValidity(Model):
    kind: Literal["interval"]
    start: Boundary
    end: Boundary

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.start.kind == self.end.kind == "unknown":
            raise ValueError("use entirely unknown validity for two unknown bounds")
        self.exact()
        return self

    def exact(self) -> ExactInterval | None:
        if self.start.kind == "unknown" or self.end.kind == "unknown":
            return None
        return ExactInterval(
            start=self.start.at if isinstance(self.start, KnownBoundary) else None,
            end=self.end.at if isinstance(self.end, KnownBoundary) else None,
        )


Validity = Annotated[IntervalValidity | UnknownValidity, Field(discriminator="kind")]


def from_legacy(validity: ValidTime) -> Validity:
    if isinstance(validity, UnknownValidity):
        return validity
    return IntervalValidity(
        kind="interval",
        start=KnownBoundary(kind="known", at=validity.start)
        if validity.start is not None
        else OtherBoundary(kind="unbounded"),
        end=KnownBoundary(kind="known", at=validity.end)
        if validity.end is not None
        else OtherBoundary(kind="unbounded"),
    )


def to_legacy(validity: Validity) -> ValidTime:
    if isinstance(validity, IntervalValidity):
        interval = validity.exact()
        if interval is not None and (interval.start is not None or interval.end is not None):
            return KnownValidity(kind="known", start=interval.start, end=interval.end)
    return UnknownValidity(kind="unknown")


def membership(validity: Validity, instant: datetime) -> Membership:
    if isinstance(validity, UnknownValidity):
        return "possible"
    if isinstance(validity.start, KnownBoundary) and instant < validity.start.at:
        return "outside"
    if isinstance(validity.end, KnownBoundary) and instant >= validity.end.at:
        return "outside"
    if validity.start.kind == "unknown" or validity.end.kind == "unknown":
        return "possible"
    return "definite"
