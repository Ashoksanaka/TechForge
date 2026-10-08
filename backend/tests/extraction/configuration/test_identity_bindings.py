from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.extraction.configuration import (
    ConfigurationArtifact,
    ConfigurationComponent,
    ConfigurationInterface,
    IdentityBinding,
    build_configuration_model,
    deterministic_binding_id,
    identity_binding_evidence,
)
from app.model.enums import ExtractionMethod, SourceType

_FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_explicit_binding_is_declarative_and_deterministic() -> None:
    first = IdentityBinding(
        architecture_entity_id="Handler",
        implementation_entity_id="src_fn_firmware_c_sensor_dispatch",
        implementation_kind="function",
    )
    second = IdentityBinding(
        architecture_entity_id="Handler",
        implementation_entity_id="src_fn_firmware_c_sensor_dispatch",
        implementation_kind="function",
    )
    assert first.id == second.id == deterministic_binding_id(first)
    assert first.id.startswith("cfg_bind_")
    assert first.evidence == second.evidence
    evid = identity_binding_evidence(first, "gateway_config.json", 0)
    assert evid.source_type is SourceType.configuration
    assert evid.extraction_method is ExtractionMethod.parser
    assert evid.artifact == "gateway_config.json"
    assert evid.location is None
    assert "$.identity_bindings[0]" in (evid.excerpt or "")
    assert evid.id == first.evidence[0]


def test_endpoint_binding_optional_fields() -> None:
    binding = IdentityBinding(
        architecture_entity_id="MQTT__interface",
        implementation_entity_id="src_iface_proto_mqtt",
        implementation_kind="interface",
        endpoint="mqtt://broker/status",
        protocol="mqtt",
        port=1883,
    )
    assert binding.port == 1883
    assert binding.bus is None
    dumped = binding.model_dump()
    assert "encrypted" not in dumped
    assert "authenticated" not in dumped
    assert "exposure" not in dumped


def test_fixture_files_load() -> None:
    handler = ConfigurationArtifact.model_validate_json((_FIXTURES / "identity_binding_handler.json").read_text())
    endpoint = ConfigurationArtifact.model_validate_json((_FIXTURES / "identity_binding_endpoint.json").read_text())
    assert handler.identity_bindings[0].architecture_entity_id == "Handler"
    assert endpoint.identity_bindings[0].port == 1883


def test_invalid_bindings_rejected() -> None:
    with pytest.raises(ValidationError):
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="")
    with pytest.raises(ValidationError):
        IdentityBinding(architecture_entity_id="   ", implementation_entity_id="impl")
    with pytest.raises(ValidationError):
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="impl", port=0)
    with pytest.raises(ValidationError):
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="impl", port=70000)
    with pytest.raises(ValidationError):
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="impl", extra="no")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        ConfigurationArtifact(
            identity_bindings=[
                IdentityBinding(architecture_entity_id="A", implementation_entity_id="B", id="dup"),
                IdentityBinding(architecture_entity_id="C", implementation_entity_id="D", id="dup"),
            ]
        )
    with pytest.raises(ValidationError):
        ConfigurationArtifact(
            identity_bindings=[
                IdentityBinding(architecture_entity_id="A", implementation_entity_id="B"),
                IdentityBinding(architecture_entity_id="A", implementation_entity_id="B", endpoint="x"),
            ]
        )


def test_names_and_protocol_words_do_not_create_bindings() -> None:
    artifact = ConfigurationArtifact(
        components=[ConfigurationComponent(id="Handler")],
        interfaces=[ConfigurationInterface(id="MQTT__interface", protocol="mqtt")],
    )
    assert artifact.identity_bindings == []
    blob = json.dumps(artifact.model_dump(mode="json"))
    assert "handle_request" not in blob
    assert "mqtt_publish" not in blob


def test_bindings_do_not_change_canonical_model() -> None:
    base = ConfigurationArtifact(
        components=[ConfigurationComponent(id="Handler")],
        interfaces=[ConfigurationInterface(id="MQTT__interface", protocol="mqtt")],
    )
    bound = ConfigurationArtifact(
        components=[ConfigurationComponent(id="Handler")],
        interfaces=[ConfigurationInterface(id="MQTT__interface", protocol="mqtt")],
        identity_bindings=[
            IdentityBinding(
                architecture_entity_id="Handler",
                implementation_entity_id="src_fn_firmware_c_handle_request",
                implementation_kind="function",
            )
        ],
    )
    assert build_configuration_model(base).model_dump(mode="json") == build_configuration_model(bound).model_dump(mode="json")


def test_old_configuration_json_still_loads() -> None:
    artifact = ConfigurationArtifact.model_validate({"interfaces": [{"id": "App__interface", "protocol": "HTTP"}]})
    assert artifact.identity_bindings == []
    model = build_configuration_model(artifact)
    assert model.interfaces[0].id == "App__interface"
