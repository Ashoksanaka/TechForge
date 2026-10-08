from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture
from app.extraction.configuration import ConfigurationArtifact, IdentityBinding
from app.extraction.source_code.extractor import extract_source_tree
from app.model.enums import InterfaceType, PrivilegeLevel, SecurityStatus
from app.security.drift.identity_binding_alignment import extra_ids_from_source_ir
from app.security.drift.source_alignment import AlignmentMethod, align_and_compare, align_canonical_models
from app.security.drift.source_cases import architecture_evidence, component, interface, model, source_evidence

_PROBE = Path(__file__).resolve().parents[2] / "extraction" / "source_code" / "fixtures" / "embedded_probe"
_STRUCTURE = Path(__file__).resolve().parents[2] / "extraction" / "source_code" / "fixtures" / "source_structure"


def _binding(**kwargs) -> IdentityBinding:
    return IdentityBinding(**kwargs)


def test_handler_function_binding_is_explicit_not_name() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE))
    handle = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "handle_request")
    baseline, _ = align_and_compare(architecture, implementation)
    assert not any(item.architecture_entity_id == "Handler" and item.implementation_entity_id for item in baseline.matches)
    binding = _binding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")
    alignment, findings = align_and_compare(
        architecture, implementation, identity_bindings=[binding], extra_implementation_ids=extra
    )
    diag = alignment.binding_diagnostics[0]
    assert diag.classification == "ACCEPTED_EXPLICIT_BINDING"
    assert "configuration/parser" in diag.provenance
    assert any(
        item.architecture_entity_id == "Handler"
        and item.implementation_entity_id == handle
        and item.alignment_method is AlignmentMethod.explicit_binding
        for item in alignment.matches
    )
    assert findings == []
    named = _binding(architecture_entity_id="Handler", implementation_entity_id="handle_request", implementation_kind="function")
    unresolved, _ = align_and_compare(
        architecture, implementation, identity_bindings=[named], extra_implementation_ids=extra
    )
    assert unresolved.binding_diagnostics[0].classification == "UNRESOLVED_ENTITY"


def test_sensor_class_and_update_function() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE)) | extra_ids_from_source_ir(extract_source_tree(_STRUCTURE))
    sensor = next(
        item.id
        for item in extract_source_tree(_STRUCTURE).structural_units
        if item.name == "SensorDriver" and "b_class" in item.id
    )
    firmware = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "firmware_update")
    bindings = [
        _binding(architecture_entity_id="Sensor", implementation_entity_id=sensor, implementation_kind="module"),
        _binding(architecture_entity_id="Update", implementation_entity_id=firmware, implementation_kind="function"),
    ]
    alignment, _ = align_and_compare(architecture, implementation, identity_bindings=bindings, extra_implementation_ids=extra)
    by_arch = {item.architecture_entity_id: item.classification for item in alignment.binding_diagnostics}
    assert by_arch["Sensor"] == "ACCEPTED_EXPLICIT_BINDING"
    assert by_arch["Update"] == "ACCEPTED_EXPLICIT_BINDING"
    assert any(item.id == "Sensor" for item in architecture.external_entities)


def test_spi_and_endpoint_bindings() -> None:
    arch_e = architecture_evidence()
    src_e = source_evidence()
    architecture = model(
        system_id="arch",
        evidence=[arch_e],
        interfaces=[
            interface(
                interface_id="SPI__interface",
                name="Sensor bus",
                protocol="SPI",
                evidence="e_arch",
                interface_type=InterfaceType.peripheral,
            ),
            interface(interface_id="HTTP__interface", name="Cloud API", protocol="HTTP", evidence="e_arch"),
        ],
    )
    implementation = model(
        system_id="src",
        evidence=[src_e],
        interfaces=[
            interface(
                interface_id="src_spi",
                name="xfer0",
                protocol=None,
                evidence="e_src",
                interface_type=InterfaceType.peripheral,
            ),
            interface(interface_id="src_http", name="listen0", protocol=None, evidence="e_src"),
        ],
    )
    bindings = [
        _binding(architecture_entity_id="SPI__interface", implementation_entity_id="src_spi", implementation_kind="interface", bus="SPI"),
        _binding(
            architecture_entity_id="HTTP__interface",
            implementation_entity_id="src_http",
            implementation_kind="endpoint",
            endpoint="http://device",
            protocol="http",
            port=80,
        ),
    ]
    alignment, findings = align_and_compare(architecture, implementation, identity_bindings=bindings)
    classes = {item.architecture_entity_id: item.classification for item in alignment.binding_diagnostics}
    assert classes["SPI__interface"] == "ACCEPTED_EXPLICIT_BINDING"
    assert classes["HTTP__interface"] == "ACCEPTED_EXPLICIT_BINDING"
    assert findings == []
    http = next(item for item in alignment.matches if item.architecture_entity_id == "HTTP__interface")
    assert http.alignment_method is AlignmentMethod.explicit_binding
    assert http.binding_id


def test_unresolved_and_cardinality() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE))
    handle = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "handle_request")
    firmware = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "firmware_update")
    missing_arch = _binding(architecture_entity_id="NoSuchComponent", implementation_entity_id=handle, implementation_kind="function")
    missing_impl = _binding(architecture_entity_id="Handler", implementation_entity_id="NoSuchImpl", implementation_kind="function")
    one_to_many = [
        _binding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
        _binding(architecture_entity_id="Handler", implementation_entity_id=firmware, implementation_kind="function"),
    ]
    many_to_one = [
        _binding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
        _binding(architecture_entity_id="Update", implementation_entity_id=handle, implementation_kind="function"),
    ]
    left, _ = align_and_compare(architecture, implementation, identity_bindings=[missing_arch], extra_implementation_ids=extra)
    right, _ = align_and_compare(architecture, implementation, identity_bindings=[missing_impl], extra_implementation_ids=extra)
    amb_n, _ = align_and_compare(architecture, implementation, identity_bindings=one_to_many, extra_implementation_ids=extra)
    amb_m, _ = align_and_compare(architecture, implementation, identity_bindings=many_to_one, extra_implementation_ids=extra)
    assert left.binding_diagnostics[0].classification == "UNRESOLVED_ENTITY"
    assert right.binding_diagnostics[0].classification == "UNRESOLVED_ENTITY"
    assert all(item.classification == "AMBIGUOUS_BINDING" for item in amb_n.binding_diagnostics)
    assert all(item.classification == "AMBIGUOUS_BINDING" for item in amb_m.binding_diagnostics)
    assert not any(item.alignment_method is AlignmentMethod.explicit_binding for item in amb_n.matches)


def test_corroborating_and_conflicting_l2() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE))
    same = _binding(
        architecture_entity_id="MQTT__interface",
        implementation_entity_id="src_iface_proto_mqtt",
        implementation_kind="interface",
    )
    conflict = _binding(
        architecture_entity_id="MQTT__interface",
        implementation_entity_id="src_iface_uart",
        implementation_kind="interface",
    )
    aligned_same, _ = align_and_compare(architecture, implementation, identity_bindings=[same], extra_implementation_ids=extra)
    aligned_conflict, _ = align_and_compare(
        architecture, implementation, identity_bindings=[conflict], extra_implementation_ids=extra
    )
    assert aligned_same.binding_diagnostics[0].classification == "CORROBORATING_BINDING"
    mqtt = next(item for item in aligned_same.matches if item.architecture_entity_id == "MQTT__interface")
    assert mqtt.alignment_method is AlignmentMethod.protocol_type
    assert mqtt.binding_id == same.id
    assert aligned_conflict.binding_diagnostics[0].classification == "CONFLICTING_BINDING"
    mqtt_conflict = next(item for item in aligned_conflict.matches if item.architecture_entity_id == "MQTT__interface")
    assert mqtt_conflict.implementation_entity_id == "src_iface_proto_mqtt"
    assert mqtt_conflict.alignment_method is AlignmentMethod.protocol_type


def test_no_binding_preserves_unmatched() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    left, left_findings = align_and_compare(architecture, implementation)
    right, right_findings = align_and_compare(architecture, implementation, identity_bindings=[], extra_implementation_ids=set())
    assert left.model_dump(mode="json") == right.model_dump(mode="json")
    assert left_findings == right_findings
    assert any(item.architecture_entity_id == "Handler" for item in left.unmatched_architecture)


def test_duplicate_ids_remain_schema_invalid() -> None:
    with pytest.raises(ValidationError):
        ConfigurationArtifact(
            identity_bindings=[
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="src_fn_firmware_c_handle_request", id="dup"),
                IdentityBinding(architecture_entity_id="Update", implementation_entity_id="src_fn_firmware_c_firmware_update", id="dup"),
            ]
        )


def test_security_properties_not_mutated() -> None:
    arch_e = architecture_evidence()
    src_e = source_evidence()
    architecture = model(
        system_id="arch",
        evidence=[arch_e],
        components=[component(component_id="App", name="App", evidence="e_arch", privilege=PrivilegeLevel.user)],
        interfaces=[
            interface(
                interface_id="HTTPS__interface",
                name="HTTPS",
                protocol="HTTPS",
                evidence="e_arch",
                encrypted=SecurityStatus.enabled,
            )
        ],
    )
    implementation = model(
        system_id="src",
        evidence=[src_e],
        components=[component(component_id="src_app", name="probe", evidence="e_src", privilege=PrivilegeLevel.unknown)],
        interfaces=[
            interface(
                interface_id="src_https",
                name="listen",
                protocol=None,
                evidence="e_src",
                encrypted=SecurityStatus.unknown,
            )
        ],
    )
    bindings = [
        _binding(
            architecture_entity_id="HTTPS__interface",
            implementation_entity_id="src_https",
            implementation_kind="endpoint",
            endpoint="https://device",
            protocol="https",
        ),
        _binding(architecture_entity_id="App", implementation_entity_id="src_app", implementation_kind="module"),
    ]
    before = (
        implementation.interfaces[0].encrypted,
        implementation.components[0].privilege_level,
        architecture.interfaces[0].encrypted,
        architecture.components[0].privilege_level,
    )
    _, findings = align_and_compare(architecture, implementation, identity_bindings=bindings)
    after = (
        implementation.interfaces[0].encrypted,
        implementation.components[0].privilege_level,
        architecture.interfaces[0].encrypted,
        architecture.components[0].privilege_level,
    )
    assert before == after
    assert findings == []


def test_drift_only_after_accepted_comparable_pair() -> None:
    arch_e = architecture_evidence()
    src_e = source_evidence()
    architecture = model(
        system_id="arch",
        evidence=[arch_e],
        interfaces=[
            interface(
                interface_id="TLS__interface",
                name="edge",
                protocol="HTTPS",
                evidence="e_arch",
                encrypted=SecurityStatus.enabled,
            )
        ],
    )
    unknown = model(
        system_id="src",
        evidence=[src_e],
        interfaces=[
            interface(interface_id="src_tls", name="sock0", protocol=None, evidence="e_src", encrypted=SecurityStatus.unknown)
        ],
    )
    disabled = model(
        system_id="src",
        evidence=[src_e],
        interfaces=[
            interface(interface_id="src_tls", name="sock0", protocol=None, evidence="e_src", encrypted=SecurityStatus.disabled)
        ],
    )
    binding = _binding(architecture_entity_id="TLS__interface", implementation_entity_id="src_tls", implementation_kind="interface")
    _, unknown_findings = align_and_compare(architecture, unknown, identity_bindings=[binding])
    _, disabled_findings = align_and_compare(architecture, disabled, identity_bindings=[binding])
    _, unresolved_findings = align_and_compare(
        architecture,
        unknown,
        identity_bindings=[_binding(architecture_entity_id="TLS__interface", implementation_entity_id="missing", implementation_kind="interface")],
    )
    assert unknown_findings == []
    assert [item.property_name for item in disabled_findings] == ["encryption"]
    assert unresolved_findings == []


def test_l1_l2_not_overridden() -> None:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    assert "identity_bindings" not in align_canonical_models.__code__.co_varnames
    baseline = align_canonical_models(architecture, implementation)
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE))
    handle = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "handle_request")
    alignment, _ = align_and_compare(
        architecture,
        implementation,
        identity_bindings=[_binding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")],
        extra_implementation_ids=extra,
    )
    l1_ids = {(item.architecture_entity_id, item.implementation_entity_id, item.alignment_method.value) for item in baseline.matches}
    overlay = {(item.architecture_entity_id, item.implementation_entity_id, item.alignment_method.value) for item in alignment.matches}
    assert l1_ids <= overlay
