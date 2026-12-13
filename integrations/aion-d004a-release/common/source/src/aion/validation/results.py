"""Shared validation-result construction at untrusted boundaries."""

from typing import Literal, TypeVar

from pydantic import ValidationError

from aion.contracts import Contract, ValidationResult
from aion.contracts.integration import Diagnostic, DiagnosticCode

RecordKind = Literal["entity", "evidence", "claim", "mutation"]
Payload = TypeVar("Payload", bound=Contract)
InputError = ValidationError | ValueError | RecursionError
GAP_CODES = {"unknown_entity_type", "unknown_predicate"}


def parse_payload[Payload: Contract](
    model: type[Payload], payload: str | bytes | Payload
) -> Payload:
    if isinstance(payload, (str, bytes)):
        return model.from_json(payload)
    return model.model_validate(payload)


def issue(
    code: DiagnosticCode, message: str, *path: str | int, concept_id: str | None = None
) -> Diagnostic:
    return Diagnostic(code=code, message=message, path=path, concept_id=concept_id)


def result(target: RecordKind, record_id: str | None, *diagnostics: Diagnostic) -> ValidationResult:
    outcome: Literal["valid", "invalid", "representation_gap"] = "valid"
    if diagnostics:
        outcome = (
            "representation_gap"
            if all(item.code in GAP_CODES for item in diagnostics)
            else "invalid"
        )
    return ValidationResult(
        schema_version="1.0",
        target=target,
        record_id=record_id,
        outcome=outcome,
        diagnostics=diagnostics,
    )


def malformed(target: RecordKind, error: InputError) -> ValidationResult:
    if isinstance(error, ValidationError):
        diagnostics = tuple(
            issue("invalid_payload", entry["msg"], *entry["loc"])
            for entry in error.errors(include_input=False, include_context=False, include_url=False)
        )
        return result(target, None, *diagnostics)
    message = "JSON nesting is too deep" if isinstance(error, RecursionError) else str(error)
    return result(target, None, issue("invalid_payload", message))
