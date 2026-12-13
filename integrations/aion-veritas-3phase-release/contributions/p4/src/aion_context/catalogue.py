"""Versioned intent and mandatory slot catalogue loader."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def default_catalogue_path() -> Path:
    """Return the default path to the versioned intent/slot catalogue."""
    return Path(__file__).resolve().parents[2] / "catalogue" / "intent_slot_catalogue.v1.json"


@dataclass(frozen=True, slots=True)
class IntentSpec:
    """Specification of one supported analytical or PREVENT intent."""

    intent_id: str
    display_name: str
    description: str
    target_contract: str
    target_schema: str
    target_op: str
    mandatory_slots: tuple[dict[str, Any], ...]
    optional_slots: tuple[str, ...]
    abstention_conditions: tuple[str, ...]
    contract_note: str | None = None


@dataclass(frozen=True, slots=True)
class IntentCatalogue:
    """Immutable in-memory representation of the versioned intent/slot catalogue."""

    catalogue_version: str
    source_commit: str
    authoritative_pins: dict[str, str]
    intents: dict[str, IntentSpec]
    auxiliary_operations: tuple[dict[str, Any], ...]
    edge_case_categories: tuple[str, ...]

    def get(self, intent_id: str) -> IntentSpec | None:
        return self.intents.get(intent_id)

    @property
    def intent_ids(self) -> tuple[str, ...]:
        return tuple(self.intents.keys())


def load_catalogue(path: Path | None = None) -> IntentCatalogue:
    """Load and parse the versioned intent and slot catalogue JSON."""
    target = path if path is not None else default_catalogue_path()
    raw = json.loads(target.read_text(encoding="utf-8"))
    intents: dict[str, IntentSpec] = {}
    for entry in raw["intents"]:
        spec = IntentSpec(
            intent_id=entry["intent_id"],
            display_name=entry["display_name"],
            description=entry["description"],
            target_contract=entry["target_contract"],
            target_schema=entry["target_schema"],
            target_op=entry["target_op"],
            mandatory_slots=tuple(entry["mandatory_slots"]),
            optional_slots=tuple(entry.get("optional_slots", ())),
            abstention_conditions=tuple(entry["abstention_conditions"]),
            contract_note=entry.get("contract_note"),
        )
        intents[spec.intent_id] = spec
    return IntentCatalogue(
        catalogue_version=raw["catalogue_version"],
        source_commit=raw["source_commit"],
        authoritative_pins=dict(raw["authoritative_pins"]),
        intents=intents,
        auxiliary_operations=tuple(raw.get("auxiliary_contract_operations", ())),
        edge_case_categories=tuple(raw.get("edge_case_categories", ())),
    )
