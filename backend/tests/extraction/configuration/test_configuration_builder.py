from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.extraction import configuration as configuration_module
from app.extraction.configuration import (
    ConfigurationArtifact,
    ConfigurationComponent,
    ConfigurationDataStore,
    ConfigurationInterface,
    build_configuration_model,
)
from app.model.enums import PrivilegeLevel, SecurityStatus, SourceType


def test_minimal_interface_fact() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTP")],
    )
    model = build_configuration_model(artifact)
    assert len(model.interfaces) == 1
    assert model.interfaces[0].id == "App__interface"
    assert model.interfaces[0].protocol == "HTTP"
    assert model.components == []
    assert model.external_entities == []
    assert model.data_flows == []
    assert model.trust_boundaries == []
    assert model.attack_surfaces == []


def test_component_privilege() -> None:
    artifact = ConfigurationArtifact(
        components=[ConfigurationComponent(id="App", privilege_level=PrivilegeLevel.user)],
    )
    model = build_configuration_model(artifact)
    assert model.components[0].id == "App"
    assert model.components[0].privilege_level is PrivilegeLevel.user


def test_datastore_encryption() -> None:
    artifact = ConfigurationArtifact(
        datastores=[ConfigurationDataStore(id="Flash", encrypted=SecurityStatus.disabled)],
    )
    model = build_configuration_model(artifact)
    assert model.data_stores[0].id == "Flash"
    assert model.data_stores[0].encrypted is SecurityStatus.disabled


def test_configuration_evidence_is_attached() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTP")],
    )
    model = build_configuration_model(artifact, artifact_name="deploy.json")
    assert model.evidence
    assert all(item.source_type is SourceType.configuration for item in model.evidence)
    assert all(item.artifact == "deploy.json" for item in model.evidence)
    assert all(item.excerpt is None for item in model.evidence)
    assert model.interfaces[0].evidence == [model.evidence[0].id]


def test_evidence_ids_are_deterministic() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTP")],
        components=[ConfigurationComponent(id="App")],
    )
    first = build_configuration_model(artifact)
    second = build_configuration_model(artifact)
    assert [item.id for item in first.evidence] == [item.id for item in second.evidence]
    assert "cfg_interface_App__interface" in {item.id for item in first.evidence}
    assert "cfg_component_App" in {item.id for item in first.evidence}


def test_unknown_properties_remain_unknown() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="App__interface",
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
            )
        ],
    )
    model = build_configuration_model(artifact)
    assert model.interfaces[0].encrypted is SecurityStatus.unknown
    assert model.interfaces[0].authenticated is SecurityStatus.unknown


def test_missing_properties_are_unknown_not_disabled() -> None:
    artifact = ConfigurationArtifact(interfaces=[ConfigurationInterface(id="App__interface")])
    model = build_configuration_model(artifact)
    assert model.interfaces[0].protocol is None
    assert model.interfaces[0].encrypted is SecurityStatus.unknown
    assert model.interfaces[0].authenticated is SecurityStatus.unknown


def test_unknown_fields_rejected() -> None:
    with pytest.raises(ValidationError):
        ConfigurationInterface(id="App__interface", extra="no")
    with pytest.raises(ValidationError):
        ConfigurationArtifact.model_validate({"interfaces": [{"id": "x", "port": 80}]})


def test_invalid_enum_rejected() -> None:
    with pytest.raises(ValidationError):
        ConfigurationInterface(id="App__interface", encrypted="maybe")


def test_input_artifact_is_not_mutated() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTP")],
    )
    before = artifact.model_dump()
    build_configuration_model(artifact)
    assert artifact.model_dump() == before


def test_ids_preserved_exactly() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface")],
        components=[ConfigurationComponent(id="App")],
        datastores=[ConfigurationDataStore(id="Flash")],
    )
    model = build_configuration_model(artifact)
    assert model.interfaces[0].id == "App__interface"
    assert model.components[0].id == "App"
    assert model.data_stores[0].id == "Flash"


def test_different_ids_are_not_fuzzy_matched_in_the_model() -> None:
    artifact = ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface"), ConfigurationInterface(id="Svc__interface")],
    )
    model = build_configuration_model(artifact)
    assert [item.id for item in model.interfaces] == ["App__interface", "Svc__interface"]


def test_module_does_not_import_providers() -> None:
    source = inspect.getsource(configuration_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
