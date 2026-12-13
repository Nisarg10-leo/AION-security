"""Wire primitives and canonical JSON for the v1 contracts."""

import json
import re
from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
)

RecordId = Annotated[
    str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
]
SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
IRI_PATTERN = r"^[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+$"
TIME_PATTERN = (
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)


def _unicode_scalar_text(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("text contains an unpaired surrogate") from error
    return value


ScalarText = Annotated[str, AfterValidator(_unicode_scalar_text)]
Text = Annotated[ScalarText, StringConstraints(min_length=1), Field(pattern=r"\S")]


def _iri(value: str) -> str:
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("IRI has an invalid percent escape")
    parsed = urlsplit(value)
    if parsed.scheme in {"https", "http"} and not parsed.hostname:
        raise ValueError("HTTP(S) identifiers require a host")
    return value


SemanticId = Annotated[str, StringConstraints(pattern=IRI_PATTERN), AfterValidator(_iri)]


def _utc_timestamp(value: object) -> datetime:
    if isinstance(value, str):
        if not re.fullmatch(TIME_PATTERN, value, flags=re.ASCII) or value.endswith("-00:00"):
            raise ValueError(
                "expected RFC 3339 with a known offset and up to six fractional digits"
            )
        if value[-1] != "Z" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
            raise ValueError("invalid UTC offset")
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("expected a timezone-aware timestamp")
    try:
        return value.astimezone(UTC)
    except OverflowError as error:
        raise ValueError("timestamp falls outside the supported UTC calendar") from error


Timestamp = Annotated[datetime, BeforeValidator(_utc_timestamp)]


class Model(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, revalidate_instances="always"
    )


class WireModel(Model):
    @classmethod
    def from_json(cls, data: str | bytes) -> Self:
        # Check before Pydantic parsing to prevent last-value-wins for duplicate keys.
        json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        return cls.model_validate_json(data)


class Contract(WireModel):
    schema_version: Literal["1.0"]


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def canonical_json(model: Model) -> bytes:
    """Use AION v1 canonical JSON for identity comparison and proposal hashing."""
    return json.dumps(
        model.model_dump(mode="json"),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
