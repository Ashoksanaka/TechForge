from __future__ import annotations

from pathlib import Path

from app.extraction.source_code import build_source_code_canonical_model, extract_source_tree
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustLevel,
)
from app.security.attack_surface.detector import detect_attack_surfaces

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "embedded_probe"


def _model():
    return build_source_code_canonical_model(extract_source_tree(_FIXTURE))


def test_software_component_and_unknown_defaults() -> None:
    model = _model()
    assert len(model.components) == 1
    component = model.components[0]
    assert component.type is ComponentType.software
    assert component.privilege_level is PrivilegeLevel.unknown
    assert component.trust_level is TrustLevel.unknown
    assert component.evidence
    assert model.system.version == "source_code_ir_v1"
    assert model.threats == []
    assert model.attack_trees == []
    assert model.security_tests == []
    assert model.security_properties == []


def test_interface_and_protocol_mapping() -> None:
    model = _model()
    by_name = {item.name: item for item in model.interfaces}
    by_id = {item.id: item for item in model.interfaces}
    assert by_name["UART"].type is InterfaceType.physical
    assert by_name["SPI"].type is InterfaceType.peripheral
    assert by_name["I2C"].type is InterfaceType.peripheral
    assert by_name["JTAG"].type is InterfaceType.physical
    assert by_name["GPIO"].type is InterfaceType.peripheral
    assert by_name["DMA"].type is InterfaceType.memory
    assert any(item.type is InterfaceType.network and item.protocol is None for item in model.interfaces)
    assert by_name["MQTT"].type is InterfaceType.network
    assert by_name["HTTP"].type is InterfaceType.network
    assert by_name["HTTPS"].type is InterfaceType.network
    for iface in model.interfaces:
        assert iface.authenticated is SecurityStatus.unknown
        assert iface.encrypted is SecurityStatus.unknown
        assert iface.exposure is ExposureLevel.unknown
        assert iface.component == model.components[0].id
        assert iface.evidence
        assert set(iface.evidence) <= {item.id for item in model.evidence}
    assert "src_iface_uart" in by_id
    assert "src_iface_proto_mqtt" in by_id


def test_flash_store_unknown_encryption() -> None:
    model = _model()
    assert len(model.data_stores) == 1
    store = model.data_stores[0]
    assert store.type == "flash"
    assert store.encrypted is SecurityStatus.unknown
    assert store.evidence
    assert model.data_flows
    assert model.data_flows[0].source == model.components[0].id
    assert model.data_flows[0].destination == store.id


def test_evidence_provenance_repeatable_ids() -> None:
    first = _model()
    second = build_source_code_canonical_model(extract_source_tree(_FIXTURE))
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    catalog = {item.id for item in first.evidence}
    assert all(item.source_type is SourceType.source_code for item in first.evidence)
    entities = first.components + first.interfaces + first.data_stores + first.data_flows
    for entity in entities:
        assert entity.evidence
        assert set(entity.evidence) <= catalog
        assert not any(path.startswith("/") for path in (item.artifact for item in first.evidence))


def test_negative_controls_no_security_claims() -> None:
    model = _model()
    dumped = model.model_dump_json().lower()
    assert "fault injection" not in dumped
    assert "root of trust" not in dumped
    assert "stride" not in dumped
    assert "emb3d" not in dumped
    assert "buffer overflow" not in dumped
    assert model.threats == []
    assert model.security_properties == []
    https = next(item for item in model.interfaces if item.protocol == "HTTPS")
    assert https.authenticated is SecurityStatus.unknown
    assert https.encrypted is SecurityStatus.unknown
    spi = next(item for item in model.interfaces if item.protocol == "SPI")
    dma = next(item for item in model.interfaces if item.protocol == "DMA")
    assert spi.id != dma.id
    assert not any("overflow" in (item.name or "").lower() for item in model.interfaces)


def test_attack_surface_compatibility_only() -> None:
    model = _model()
    surfaces = detect_attack_surfaces(model)
    assert surfaces
    assert len(surfaces) == 23
    for surface in surfaces:
        assert surface.evidence
        assert set(surface.evidence) <= {item.id for item in model.evidence}
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
