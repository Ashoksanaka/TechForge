from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import (
    ComponentType,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)


def _classify(text: str, artifact: str = "test.mmd"):
    return build_canonical_model(parse_mermaid(text), artifact)


def _by_id(items: list):
    return {item.id: item for item in items}


def test_external_entity_keyword_classification() -> None:
    model = _classify("flowchart LR\nCloud[Monitoring Cloud]\nAdmin[Administrator]")
    names = {item.name for item in model.external_entities}
    assert "Monitoring Cloud" in names
    assert "Administrator" in names
    assert all(item.type is ComponentType.external for item in model.external_entities)
    assert all(item.trust_level is TrustLevel.untrusted for item in model.external_entities)


def test_external_sensor_classification() -> None:
    model = _classify("flowchart LR\nSensor[External Sensor]")
    assert model.external_entities[0].name == "External Sensor"
    assert model.external_entities[0].type is ComponentType.external


def test_sensor_handler_is_not_external() -> None:
    model = _classify("flowchart LR\nHandler[Sensor Handler]")
    assert model.external_entities == []
    assert model.components[0].name == "Sensor Handler"
    assert model.components[0].type is not ComponentType.external


def test_mqtt_is_classified_as_network() -> None:
    model = _classify("flowchart LR\nMQTT[MQTT Service]")
    iface = model.interfaces[0]
    assert iface.type is InterfaceType.network
    assert iface.protocol == "MQTT"
    assert model.components[0].type is ComponentType.service


def test_jtag_is_classified_as_physical() -> None:
    model = _classify("flowchart LR\nJTAG[JTAG Debug]")
    iface = model.interfaces[0]
    assert iface.type is InterfaceType.physical
    assert iface.protocol == "JTAG"


def test_uart_is_classified_as_physical() -> None:
    model = _classify("flowchart LR\nUART[UART Console]")
    iface = model.interfaces[0]
    assert iface.type is InterfaceType.physical
    assert iface.protocol == "UART"


def test_spi_is_classified_as_peripheral() -> None:
    model = _classify("flowchart LR\nSPI[SPI Bus]")
    assert model.interfaces[0].type is InterfaceType.peripheral
    assert model.interfaces[0].protocol == "SPI"


def test_i2c_is_classified_as_peripheral() -> None:
    model = _classify("flowchart LR\nI2C[I2C Bus]")
    assert model.interfaces[0].type is InterfaceType.peripheral
    assert model.interfaces[0].protocol == "I2C"


def test_can_is_classified_as_peripheral() -> None:
    model = _classify("flowchart LR\nCAN[CAN Bus]")
    assert model.interfaces[0].type is InterfaceType.peripheral
    assert model.interfaces[0].protocol == "CAN"


def test_flash_is_classified_as_datastore() -> None:
    model = _classify("flowchart LR\nFlash[(Firmware Flash)]")
    store = model.data_stores[0]
    assert store.name == "Firmware Flash"
    assert store.type == "flash"
    assert store.encrypted is SecurityStatus.unknown
    assert model.components == []


def test_https_has_encrypted_enabled() -> None:
    model = _classify("flowchart LR\nAPI[HTTPS API]")
    assert model.interfaces[0].encrypted is SecurityStatus.enabled
    assert any(prop.name == "encryption" and prop.value == "enabled" for prop in model.security_properties)


def test_http_has_encrypted_disabled() -> None:
    model = _classify("flowchart LR\nAPI[HTTP API]")
    assert model.interfaces[0].encrypted is SecurityStatus.disabled


def test_mqtt_has_encrypted_unknown() -> None:
    model = _classify("flowchart LR\nMQTT[MQTT Service]")
    assert model.interfaces[0].encrypted is SecurityStatus.unknown


def test_auth_required_class_enables_interface_authentication() -> None:
    model = _classify("flowchart LR\nUpd[HTTPS Firmware Update]:::auth_required")
    assert model.interfaces[0].authenticated is SecurityStatus.enabled


def test_encryption_required_class_enables_datastore_encryption() -> None:
    model = _classify("flowchart LR\nFlash[(Firmware Flash)]:::encryption_required")
    assert model.data_stores[0].encrypted is SecurityStatus.enabled


def test_unannotated_mqtt_and_flash_remain_unknown() -> None:
    mqtt = _classify("flowchart LR\nMQTT[MQTT Service]")
    flash = _classify("flowchart LR\nFlash[(Firmware Flash)]")
    assert mqtt.interfaces[0].authenticated is SecurityStatus.unknown
    assert mqtt.interfaces[0].encrypted is SecurityStatus.unknown
    assert flash.data_stores[0].encrypted is SecurityStatus.unknown


def test_unknown_class_does_not_enable_authentication() -> None:
    model = _classify("flowchart LR\nUpd[HTTPS Firmware Update]:::mystery")
    assert model.interfaces[0].authenticated is SecurityStatus.unknown
    assert model.interfaces[0].encrypted is SecurityStatus.enabled


def test_inapplicable_classes_are_ignored() -> None:
    flash = _classify("flowchart LR\nFlash[(Firmware Flash)]:::auth_required")
    iface = _classify("flowchart LR\nMQTT[MQTT Service]:::encryption_required")
    assert flash.data_stores[0].encrypted is SecurityStatus.unknown
    assert iface.interfaces[0].authenticated is SecurityStatus.unknown
    assert iface.interfaces[0].encrypted is SecurityStatus.unknown


def test_mqtt_has_authenticated_unknown_unless_explicit() -> None:
    model = _classify("flowchart LR\nMQTT[MQTT Service]")
    assert model.interfaces[0].authenticated is SecurityStatus.unknown
    explicit = _classify("flowchart LR\nMQTT[Authenticated MQTT]")
    assert any(prop.name == "authentication" for prop in explicit.security_properties)


def test_unknown_privilege_remains_unknown() -> None:
    model = _classify("flowchart LR\nHandler[Sensor Handler]")
    assert model.components[0].privilege_level is PrivilegeLevel.unknown


def test_unknown_trust_remains_unknown() -> None:
    model = _classify("flowchart LR\nHandler[Sensor Handler]")
    assert model.components[0].trust_level is TrustLevel.unknown


def test_explicit_trusted_keyword_produces_trusted() -> None:
    model = _classify("flowchart LR\nMod[Trusted Module]")
    assert model.components[0].trust_level is TrustLevel.trusted


def test_explicit_security_statements_create_properties() -> None:
    model = _classify("flowchart LR\nBoot[Secure Boot]\nTLS[TLS enabled]")
    names = {prop.name for prop in model.security_properties}
    assert "secure_boot" in names
    assert "encryption" in names


def test_security_absence_does_not_create_disabled_properties() -> None:
    model = _classify("flowchart LR\nMQTT[MQTT Service]\nHandler[Sensor Handler]")
    assert not any(prop.value == "disabled" for prop in model.security_properties)


def test_every_parsed_node_is_represented() -> None:
    text = "flowchart LR\nA[Cloud]\nB[Handler]\nC[(Flash)]"
    ir = parse_mermaid(text)
    model = build_canonical_model(ir, "nodes.mmd")
    represented = {item.id for item in model.external_entities + model.components + model.data_stores}
    assert represented == {node.id for node in ir.nodes}


def test_every_parsed_edge_becomes_a_dataflow() -> None:
    text = "flowchart LR\nA --> B\nB -->|MQTT| C"
    ir = parse_mermaid(text)
    model = build_canonical_model(ir, "edges.mmd")
    assert len(model.data_flows) == len(ir.edges)
    assert model.data_flows[1].protocol == "MQTT"


def test_evidence_line_numbers_are_preserved() -> None:
    model = _classify("flowchart LR\n\nA[Gateway]", "arch.mmd")
    evidence = _by_id(model.evidence)[model.components[0].evidence[0]]
    assert evidence.artifact == "arch.mmd"
    assert evidence.location is not None
    assert evidence.location.line_start == 3
    assert evidence.location.line_end == 3
    assert evidence.excerpt is None


def test_mqtt_edge_label_becomes_protocol() -> None:
    model = _classify("flowchart LR\nA[Cloud]\nB[MQTT Service]\nA -->|MQTT| B")
    assert model.data_flows[0].protocol == "MQTT"
    assert model.data_flows[0].data is None


def test_firmware_update_edge_label_is_not_a_protocol() -> None:
    model = _classify("flowchart LR\nA[Cloud]\nB[Update]\nA -->|Firmware Update| B")
    assert model.data_flows[0].protocol is None
    assert model.data_flows[0].data == "Firmware Update"


def test_unknown_labels_are_classified_conservatively() -> None:
    model = _classify("flowchart LR\nBlob[Mystery Blob]")
    component = model.components[0]
    assert component.privilege_level is PrivilegeLevel.unknown
    assert component.trust_level is TrustLevel.unknown
    assert component.technology is None
    assert model.interfaces == []
    assert model.security_properties == []
