"""Pytest fixtures for AION Person 4 Context Engineering."""

from __future__ import annotations

from pathlib import Path

import pytest

from aion_context.catalogue import IntentCatalogue, load_catalogue
from aion_context.pipeline.resolver import ContextResolver
from aion_context.pipeline.stage08_schema_validation import ContractValidator
from aion_context.registry import TrustedRegistry


@pytest.fixture(scope="session")
def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def catalogue() -> IntentCatalogue:
    return load_catalogue()


@pytest.fixture(scope="session")
def registry() -> TrustedRegistry:
    return TrustedRegistry.from_directory()


@pytest.fixture(scope="session")
def validator() -> ContractValidator:
    return ContractValidator()


@pytest.fixture(scope="session")
def resolver(
    registry: TrustedRegistry,
    catalogue: IntentCatalogue,
    validator: ContractValidator,
) -> ContextResolver:
    return ContextResolver(registry=registry, catalogue=catalogue, validator=validator)
