"""Stage 8: Deterministic Pydantic wire model and JSON Schema Draft 2020-12 validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

from ..models import (
    DashboardRequest,
    GateRequest,
    GuardrailLookupSelector,
    ValidationReport,
    VeritasRequest,
)


def default_contracts_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "contracts"


class ContractValidator:
    """Validates generated request payloads against both Pydantic models and D004-A JSON Schemas."""

    def __init__(self, contracts_dir: Path | None = None) -> None:
        self.contracts_dir = contracts_dir if contracts_dir is not None else default_contracts_dir()
        self._request_schema = json.loads(
            (self.contracts_dir / "Request.schema.json").read_text(encoding="utf-8")
        )
        self._operations_schema = json.loads(
            (self.contracts_dir / "Operations.schema.json").read_text(encoding="utf-8")
        )
        self._gate_request_schema = json.loads(
            (self.contracts_dir / "GateRequest.schema.json").read_text(encoding="utf-8")
        )
        self._dashboard_request_schema = json.loads(
            (self.contracts_dir / "DashboardRequest.schema.json").read_text(encoding="utf-8")
        )

    def validate(
        self,
        contract_version: str,
        target_op: str,
        payload: dict[str, Any],
        adapter_selector: dict[str, Any] | None = None,
    ) -> ValidationReport:
        """Validate payload strictly via Pydantic and D004-A JSON Schema Draft 2020-12."""
        errors: list[str] = []
        schema_name = ""

        # 1. Strict Pydantic validation (via JSON wire representation to match WireModel.from_json)
        try:
            wire_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            if contract_version == "veritas.1":
                VeritasRequest.model_validate_json(wire_json)
            elif contract_version == "prevent.1":
                GateRequest.model_validate_json(wire_json)
            elif contract_version == "dashboard.1":
                DashboardRequest.model_validate_json(wire_json)
                if adapter_selector is not None:
                    GuardrailLookupSelector.model_validate_json(
                        json.dumps(adapter_selector, separators=(",", ":"), sort_keys=True)
                    )
            else:
                errors.append(f"Unknown contract version: {contract_version!r}")
        except ValidationError as exc:
            for err in exc.errors():
                loc = ".".join(str(p) for p in err.get("loc", ()))
                errors.append(f"pydantic:{loc}: {err['msg']}")

        # 2. Authoritative JSON Schema Draft 2020-12 validation
        format_checker = FormatChecker()
        try:
            if contract_version == "veritas.1":
                schema_name = f"Operations.schema.json#/$defs/{target_op}_request"
                ops_uri = (self.contracts_dir / "Operations.schema.json").as_uri()
                req_uri = (self.contracts_dir / "Request.schema.json").as_uri()
                try:
                    from referencing import Registry
                    from referencing.jsonschema import DRAFT202012

                    registry = Registry().with_resources(
                        [
                            (ops_uri, DRAFT202012.create_resource(self._operations_schema)),
                            (req_uri, DRAFT202012.create_resource(self._request_schema)),
                        ]
                    )
                    validator = Draft202012Validator(
                        {"$ref": f"{ops_uri}#/$defs/{target_op}_request"},
                        registry=registry,
                        format_checker=format_checker,
                    )
                except ImportError:  # pragma: no cover - jsonschema < 4.18 compatibility
                    resolver = jsonschema.RefResolver(
                        ops_uri,
                        self._operations_schema,
                        store={req_uri: self._request_schema},
                    )
                    validator = Draft202012Validator(
                        {"$ref": f"#/$defs/{target_op}_request"},
                        resolver=resolver,
                        format_checker=format_checker,
                    )
                for err in validator.iter_errors(payload):
                    errors.append(f"jsonschema: {err.message}")
            elif contract_version == "prevent.1":
                schema_name = "GateRequest.schema.json"
                validator = Draft202012Validator(
                    self._gate_request_schema, format_checker=format_checker
                )
                for err in validator.iter_errors(payload):
                    errors.append(f"jsonschema: {err.message}")
            elif contract_version == "dashboard.1":
                schema_name = "DashboardRequest.schema.json"
                validator = Draft202012Validator(
                    self._dashboard_request_schema, format_checker=format_checker
                )
                for err in validator.iter_errors(payload):
                    errors.append(f"jsonschema: {err.message}")
        except Exception as exc:  # pragma: no cover - defensive guard
            errors.append(f"jsonschema_validator_error: {exc}")

        return ValidationReport(valid=not errors, schema_name=schema_name, errors=errors)
