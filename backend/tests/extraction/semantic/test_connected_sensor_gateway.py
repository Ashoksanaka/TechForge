from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import ComponentType, InterfaceType, SecurityStatus
from tests.extraction.mermaid.test_connected_sensor_gateway import GATEWAY_MERMAID


def _gateway_text() -> str:
    example = (
        Path(__file__).resolve().parents[4]
        / "examples"
        / "architectures"
        / "connected_sensor_gateway.mmd"
    )
    if example.is_file():
        return example.read_text()
    return GATEWAY_MERMAID


def test_connected_sensor_gateway_integration() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    represented = {item.id for item in model.external_entities + model.components + model.data_stores}
    assert represented == {node.id for node in ir.nodes}
    assert len(model.data_flows) == len(ir.edges)

    entities = {item.name: item for item in model.external_entities}
    assert entities["Monitoring Cloud"].type is ComponentType.external
    assert entities["External Sensor"].type is ComponentType.external

    components = {item.name: item for item in model.components}
    assert "Sensor Handler" in components
    assert components["Sensor Handler"].type is not ComponentType.external
    assert components["MQTT Service"].type is ComponentType.service
    assert components["Gateway MCU"].type is ComponentType.hardware
    assert "Firmware Update Manager" in components

    stores = {item.name: item for item in model.data_stores}
    assert stores["Firmware Flash"].type == "flash"
    assert stores["Firmware Flash"].encrypted is SecurityStatus.unknown

    ifaces = {item.protocol: item for item in model.interfaces if item.protocol}
    assert ifaces["MQTT"].type is InterfaceType.network
    assert ifaces["MQTT"].encrypted is SecurityStatus.unknown
    assert ifaces["MQTT"].authenticated is SecurityStatus.unknown
    assert ifaces["JTAG"].type is InterfaceType.physical
    assert ifaces["UART"].type is InterfaceType.physical

    mqtt_flow = next(item for item in model.data_flows if item.protocol == "MQTT")
    assert mqtt_flow.source == "Cloud"
    spi_flow = next(item for item in model.data_flows if item.protocol == "SPI/I2C")
    firmware_flow = next(item for item in model.data_flows if item.data == "Firmware Update")
    assert firmware_flow.protocol is None
    assert spi_flow.destination == "Sensor"


def test_canonical_model_json_serialization() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    data = model.model_dump(mode="json")
    json_string = model.model_dump_json()
    assert data["system"]["name"] == "connected_sensor_gateway.mmd"
    assert "MQTT" in json_string
    types = {item["type"] for item in data["interfaces"]}
    assert types & {"network", "physical", "firmware"}
